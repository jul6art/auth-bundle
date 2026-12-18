<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Api\Account;

/**
 * An account that may sign in with a code received by e-mail (2.14), where its realm enables it
 * (`auth.api.realms.*.code_sign_in`). An account that does not implement it never receives a code.
 */
interface CodeSignInAccountInterface extends ApiAccountInterface
{
    /**
     * Whether this account signs in with a code: an application gives it to the accounts that have no password, and
     * refuses it to the others.
     */
    public function signsInByCode(): bool;
}
