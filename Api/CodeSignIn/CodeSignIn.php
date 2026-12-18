<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Api\CodeSignIn;

use Jul6Art\AuthBundle\Account\PasswordResetEmail;
use Jul6Art\AuthBundle\Account\PasswordResetMailer;
use Jul6Art\AuthBundle\Api\Account\ApiAccountInterface;
use Jul6Art\AuthBundle\Api\Account\CodeSignInAccountInterface;
use Jul6Art\AuthBundle\Api\Realm\CodeSignInSettings;
use Jul6Art\AuthBundle\Api\Realm\Realm;
use Jul6Art\AuthBundle\Api\Realm\Realms;
use Jul6Art\AuthBundle\Api\Security\SessionCookies;
use Jul6Art\AuthBundle\Api\Security\TwoFactorPolicy;
use Jul6Art\AuthBundle\Api\Service\Accounts;
use Psr\Cache\CacheItemPoolInterface;
use Psr\Clock\ClockInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Exception\NotFoundHttpException;
use Symfony\Component\Mime\Address;

/**
 * The sign-in by a code received by e-mail (2.14), for a realm that enables it (`auth.api.realms.*.code_sign_in`).
 *
 * - {@see request()}: six digits sent to the address, kept hashed beside a counter of tries, for the realm's time (ten
 *   minutes by default); a new code replaces the previous one. The answer is the same for every address, known or
 *   not, allowed or not: nothing tells who has an account. An address asks five codes an hour at most, a client twenty.
 * - {@see verify()}: the code, once, five tries at most, then the cookies of any sign-in ({@see SessionCookies}). An
 *   address the realm does not know becomes an account if the application provisions one
 *   ({@see CodeSignInProvisionerInterface}).
 *
 * Only an account that says it signs in by code ({@see CodeSignInAccountInterface}), active, whose realm does not
 * demand a second factor of it — the code is its only factor — ever gets a code.
 */
final readonly class CodeSignIn
{
    public const int DIGITS = 6;

    /** Wrong codes before the code is spent. */
    public const int TRIES = 5;

    /** Codes an address may ask for in an hour, and a client's address. */
    public const int ASKED_BY_ADDRESS = 5;
    public const int ASKED_BY_CLIENT = 20;

    public function __construct(
        private Realms $realms,
        private Accounts $accounts,
        private TwoFactorPolicy $policy,
        private SessionCookies $cookies,
        private PasswordResetMailer $mailer,
        private ClockInterface $clock,
        #[Autowire(service: 'auth.sign_in_codes.cache')]
        private CacheItemPoolInterface $codes,
        #[Autowire(param: 'kernel.secret')]
        private string $secret,
        private ?CodeSignInProvisionerInterface $provisioner = null,
    ) {
    }

    public function request(Request $request): Response
    {
        [$realm, $settings] = $this->realm();
        $payload = $this->payload($request);
        $email = $this->email($payload);
        if (null === $email) {
            return new JsonResponse(['error' => 'error.email.invalid'], Response::HTTP_UNPROCESSABLE_ENTITY);
        }
        if (!$this->count('address.'.$realm->name.'.'.$this->digest($email), self::ASKED_BY_ADDRESS)
            || !$this->count('client.'.$realm->name.'.'.$this->digest((string) $request->getClientIp()), self::ASKED_BY_CLIENT)) {
            return new JsonResponse(['error' => 'error.login.too_many_attempts'], Response::HTTP_TOO_MANY_REQUESTS);
        }

        $locale = \is_string($payload['locale'] ?? null) && 1 === preg_match('/^[a-z]{2}$/', $payload['locale']) ? $payload['locale'] : 'en';
        $account = $this->accounts->findByEmail($realm, $email);
        if (null === $account ? null !== $this->provisioner : $this->allowed($account)) {
            $code = str_pad((string) random_int(0, 10 ** self::DIGITS - 1), self::DIGITS, '0', \STR_PAD_LEFT);
            $expires = $this->clock->now()->modify('+'.$settings->ttl);
            $item = $this->codes->getItem($this->key($realm, $email));
            $item->set(['hash' => $this->digest($code), 'expires' => $expires->getTimestamp(), 'tries' => 0, 'locale' => $locale]);
            // A duration, not a date: the pool counts in real time, the code in the application's clock.
            $item->expiresAfter(max(1, $expires->getTimestamp() - $this->clock->now()->getTimestamp()));
            $this->codes->save($item);
            $this->send($realm, $settings, $account, $email, $account?->getPreferredLocale() ?? $locale, $code);
        }

        return new JsonResponse(['status' => 'status.code.sent'], Response::HTTP_ACCEPTED);
    }

    public function verify(Request $request): Response
    {
        [$realm] = $this->realm();
        $payload = $this->payload($request);
        $email = $this->email($payload);
        $code = \is_string($payload['code'] ?? null) ? trim($payload['code']) : '';
        $refused = new JsonResponse(['error' => 'error.code.invalid'], Response::HTTP_UNAUTHORIZED);
        if (null === $email) {
            return $refused;
        }

        $item = $this->codes->getItem($this->key($realm, $email));
        $entry = $item->isHit() ? $item->get() : null;
        if (!\is_array($entry) || !\is_string($entry['hash'] ?? null) || !\is_int($entry['expires'] ?? null) || !\is_int($entry['tries'] ?? null)
            || $this->clock->now()->getTimestamp() > $entry['expires']) {
            $this->codes->deleteItem($item->getKey());

            return $refused;
        }
        if (!hash_equals($entry['hash'], $this->digest($code))) {
            ++$entry['tries'];
            if ($entry['tries'] >= self::TRIES) {
                $this->codes->deleteItem($item->getKey());
            } else {
                $item->set($entry);
                $item->expiresAfter(max(1, $entry['expires'] - $this->clock->now()->getTimestamp()));
                $this->codes->save($item);
            }

            return $refused;
        }
        // Once: spent before anything else happens.
        $this->codes->deleteItem($item->getKey());

        $created = false;
        $account = $this->accounts->findByEmail($realm, $email);
        if (null === $account && null !== $this->provisioner) {
            $account = $this->provisioner->provision($realm, $email, \is_string($entry['locale'] ?? null) ? $entry['locale'] : 'en');
            $created = null !== $account;
        }
        if (null === $account || !$this->allowed($account)) {
            return $refused;
        }

        $remember = \is_bool($payload['remember'] ?? null) ? $payload['remember'] : true;

        return $this->cookies->issue($account, $request, ['status' => 'status.signed_in'] + ($created ? ['created' => true] : []), $remember);
    }

    /**
     * The realm of the request, if it enables the code — else a 404, as for a route that does not exist.
     *
     * @return array{Realm, CodeSignInSettings}
     */
    private function realm(): array
    {
        $realm = $this->realms->current();
        if (null === $realm?->code) {
            throw new NotFoundHttpException();
        }

        return [$realm, $realm->code];
    }

    private function allowed(ApiAccountInterface $account): bool
    {
        return $account instanceof CodeSignInAccountInterface && $account->signsInByCode() && $account->isActive() && !$this->policy->appliesTo($account);
    }

    /**
     * @return array<mixed>
     */
    private function payload(Request $request): array
    {
        try {
            $payload = json_decode($request->getContent(), true, 8, \JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return [];
        }

        return \is_array($payload) ? $payload : [];
    }

    /**
     * @param array<mixed> $payload
     */
    private function email(array $payload): ?string
    {
        $email = \is_string($payload['email'] ?? null) ? mb_strtolower(trim($payload['email'])) : '';

        return false === filter_var($email, \FILTER_VALIDATE_EMAIL) ? null : $email;
    }

    /**
     * One more in this hour's count; false once the count is full. The window is kept with the count: saving an item
     * again would not keep its expiry.
     */
    private function count(string $key, int $limit): bool
    {
        $item = $this->codes->getItem($key);
        $now = $this->clock->now()->getTimestamp();
        $window = $item->isHit() ? $item->get() : null;
        [$count, $until] = [0, $now + 3600];
        if (\is_array($window) && \is_int($window['count'] ?? null) && \is_int($window['until'] ?? null) && $now < $window['until']) {
            [$count, $until] = [$window['count'], $window['until']];
        }
        if ($count >= $limit) {
            return false;
        }
        $item->set(['count' => $count + 1, 'until' => $until]);
        $item->expiresAfter(max(1, $until - $now));
        $this->codes->save($item);

        return true;
    }

    private function key(Realm $realm, string $email): string
    {
        return 'code.'.$realm->name.'.'.$this->digest($email);
    }

    /**
     * Keyed by the kernel's secret: neither an address nor a code is ever kept in clear.
     */
    private function digest(string $value): string
    {
        return hash_hmac('sha256', $value, $this->secret);
    }

    private function send(Realm $realm, CodeSignInSettings $settings, ?ApiAccountInterface $account, string $email, string $locale, string $code): void
    {
        $this->mailer->deliver(new PasswordResetEmail(
            from: new Address($realm->mailFrom, $realm->issuer),
            to: new Address($email, $account?->getName() ?? ''),
            subject: $settings->subject,
            translationDomain: $realm->translationDomain,
            htmlTemplate: $settings->htmlTemplate,
            context: ['code' => $code, 'name' => $account?->getName(), 'app' => $realm->issuer, 'locale' => $locale, 'minutes' => $this->minutes($settings)],
            textTemplate: $settings->textTemplate,
            locale: $locale,
            subjectParameters: ['%app%' => $realm->issuer, '%code%' => $code],
        ));
    }

    /**
     * How long a code lasts, in minutes, as the e-mail says it.
     */
    private function minutes(CodeSignInSettings $settings): int
    {
        $now = $this->clock->now();

        return (int) round(($now->modify('+'.$settings->ttl)->getTimestamp() - $now->getTimestamp()) / 60);
    }
}
