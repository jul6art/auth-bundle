<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Api\Security;

use Jul6Art\AuthBundle\Api\Account\ApiAccountInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\AuthenticationContextInterface;
use Scheb\TwoFactorBundle\Security\TwoFactor\Condition\TwoFactorConditionInterface;
use Symfony\Component\DependencyInjection\Attribute\Autowire;

/**
 * Whether the second factor is mandatory: always in production, and switchable elsewhere
 * (`auth.api.two_factor_required`) — a workstation where the password alone signs in and nobody enrols. The
 * `prod` environment ignores the switch: a stray `false` on a server never opens it.
 *
 * A realm may make it optional for its accounts (`auth.api.realms.*.two_factor: optional`, 2.14): each account then
 * chooses, in production too. The other realms keep their demand.
 *
 * Off, an account that HAS enrolled still owes its code: switching the policy off never lowers the guard of an
 * account that raised it.
 */
final readonly class TwoFactorPolicy implements TwoFactorConditionInterface
{
    private bool $required;

    /** @var list<string> the account classes of the realms whose second factor is optional */
    private array $optional;

    /**
     * @param array<string, array{user_class?: mixed, two_factor?: mixed}> $realms the realms, as configured
     */
    public function __construct(
        #[Autowire(param: 'auth.api.two_factor_required')]
        bool $required,
        #[Autowire(param: 'kernel.environment')]
        string $environment,
        #[Autowire(param: 'auth.api.realms')]
        array $realms = [],
    ) {
        $this->required = $required || 'prod' === $environment;
        $optional = [];
        foreach ($realms as $realm) {
            if ('optional' === ($realm['two_factor'] ?? 'required') && \is_string($realm['user_class'] ?? null)) {
                $optional[] = $realm['user_class'];
            }
        }
        $this->optional = $optional;
    }

    public function required(): bool
    {
        return $this->required;
    }

    /**
     * Whether this account's realm demands the second factor of every account: the switch, unless its realm makes
     * it optional.
     */
    public function requiredFor(ApiAccountInterface $account): bool
    {
        foreach ($this->optional as $class) {
            if ($account instanceof $class) {
                return false;
            }
        }

        return $this->required;
    }

    /**
     * Whether this account must pass a second factor to sign in, or to confirm a sensitive action.
     */
    public function appliesTo(ApiAccountInterface $account): bool
    {
        return $this->requiredFor($account) || $account->isTotpAuthenticationEnabled();
    }

    /**
     * scheb's condition: the second factor of the sign-in.
     */
    #[\Override]
    public function shouldPerformTwoFactorAuthentication(AuthenticationContextInterface $context): bool
    {
        $account = $context->getUser();

        return !$account instanceof ApiAccountInterface || $this->appliesTo($account);
    }
}
