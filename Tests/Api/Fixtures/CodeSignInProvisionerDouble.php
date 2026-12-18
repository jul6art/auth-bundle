<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Tests\Api\Fixtures;

use Doctrine\Persistence\ManagerRegistry;
use Jul6Art\AuthBundle\Api\Account\CodeSignInAccountInterface;
use Jul6Art\AuthBundle\Api\CodeSignIn\CodeSignInProvisionerInterface;
use Jul6Art\AuthBundle\Api\Realm\Realm;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmB\Account;

/**
 * Realm B's accounts for an address it does not know: created once the address proved it owns it (its code), named
 * after it. Realm A creates none.
 */
final readonly class CodeSignInProvisionerDouble implements CodeSignInProvisionerInterface
{
    public function __construct(
        private ManagerRegistry $doctrine,
    ) {
    }

    #[\Override]
    public function provision(Realm $realm, string $email, string $locale): ?CodeSignInAccountInterface
    {
        if ('b' !== $realm->name) {
            return null;
        }
        $account = new Account($email, strstr($email, '@', true) ?: $email, $locale);
        $manager = $this->doctrine->getManager('b');
        $manager->persist($account);
        $manager->flush();

        return $account;
    }
}
