<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Api\CodeSignIn;

use Jul6Art\AuthBundle\Api\Account\CodeSignInAccountInterface;
use Jul6Art\AuthBundle\Api\Realm\Realm;

/**
 * What an application does with an address its realm does not know, once the address proved it is its own (the code
 * it received). An application that lets people sign up through the code aliases this interface to its service; without
 * one, an unknown address receives nothing — and gets the same answer as a known one.
 */
interface CodeSignInProvisionerInterface
{
    /**
     * The account to create for this address, saved — or null to refuse it.
     *
     * @param string $locale the language the request asked for, two letters
     */
    public function provision(Realm $realm, string $email, string $locale): ?CodeSignInAccountInterface;
}
