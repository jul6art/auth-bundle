<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Api\Security;

use Doctrine\Persistence\ManagerRegistry;
use Jul6Art\AuthBundle\Api\Realm\Realms;
use SymfonyCasts\Bundle\ResetPassword\Model\ResetPasswordRequestInterface;
use SymfonyCasts\Bundle\ResetPassword\Persistence\ResetPasswordRequestRepositoryInterface;

/**
 * symfonycasts' repository of reset requests, one per realm: a reset link of one application never changes the
 * password of another's account. The realm is the request's: the forgotten-password and the reset routes are
 * reached on the application's own host. Set it as `symfonycasts_reset_password.request_password_repository`.
 */
final readonly class RealmResetPasswordRequests implements ResetPasswordRequestRepositoryInterface
{
    public function __construct(
        private Realms $realms,
        private ManagerRegistry $registry,
    ) {
    }

    /**
     * @param array<string, mixed> $context what the application gave to generateResetToken(), passed on when there is one
     */
    #[\Override]
    public function createResetPasswordRequest(object $user, \DateTimeInterface $expiresAt, string $selector, string $hashedToken, array $context = []): ResetPasswordRequestInterface
    {
        $arguments = [$user, $expiresAt, $selector, $hashedToken];
        if ([] !== $context) {
            // The fifth argument joins the interface in reset-password-bundle 2.0.
            $arguments[] = $context;
        }

        return $this->repository()->createResetPasswordRequest(...$arguments);
    }

    #[\Override]
    public function getUserIdentifier(object $user): string
    {
        return $this->repository()->getUserIdentifier($user);
    }

    #[\Override]
    public function persistResetPasswordRequest(ResetPasswordRequestInterface $resetPasswordRequest): void
    {
        $this->repository()->persistResetPasswordRequest($resetPasswordRequest);
    }

    #[\Override]
    public function findResetPasswordRequest(string $selector): ?ResetPasswordRequestInterface
    {
        return $this->repository()->findResetPasswordRequest($selector);
    }

    #[\Override]
    public function getMostRecentNonExpiredRequestDate(object $user): ?\DateTimeInterface
    {
        return $this->repository()->getMostRecentNonExpiredRequestDate($user);
    }

    #[\Override]
    public function removeResetPasswordRequest(ResetPasswordRequestInterface $resetPasswordRequest): void
    {
        $this->repository()->removeResetPasswordRequest($resetPasswordRequest);
    }

    /**
     * The expired requests, which symfonycasts' cleaner purges whenever a link is asked for: those of the request's realm
     * only — another application's base, not migrated yet or out of reach, never stops this one's reset —; those of
     * every realm outside a request (`reset-password:remove-expired`).
     */
    #[\Override]
    public function removeExpiredResetPasswordRequests(): int
    {
        $current = $this->realms->current();
        $removed = 0;
        foreach (null === $current ? $this->realms->all() : [$current] as $realm) {
            $removed += $this->repositoryOf($realm->resetPasswordRequestClass)->removeExpiredResetPasswordRequests();
        }

        return $removed;
    }

    /**
     * Announced by the interface (`@method`) since symfonycasts 1.26, required by its 2.0. The realm is the
     * account's, not the request's: an account is removed from a console command as well.
     */
    public function removeRequests(object $user): void
    {
        $realm = $this->realms->of($user);
        if (null === $realm) {
            throw new \LogicException(\sprintf('No realm of the API sign-in owns the account "%s".', $user::class));
        }

        $this->repositoryOf($realm->resetPasswordRequestClass)->removeRequests($user);
    }

    private function repository(): ResetPasswordRequestRepositoryInterface
    {
        $realm = $this->realms->current();
        if (null === $realm) {
            throw new \LogicException('A reset request belongs to a realm of the API sign-in: none answers this request.');
        }

        return $this->repositoryOf($realm->resetPasswordRequestClass);
    }

    /**
     * @param class-string $class
     */
    private function repositoryOf(string $class): ResetPasswordRequestRepositoryInterface
    {
        $repository = $this->registry->getManagerForClass($class)?->getRepository($class);
        if (!$repository instanceof ResetPasswordRequestRepositoryInterface) {
            throw new \LogicException(\sprintf('The repository of "%s" must implement %s.', $class, ResetPasswordRequestRepositoryInterface::class));
        }

        return $repository;
    }
}
