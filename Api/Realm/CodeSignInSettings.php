<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Api\Realm;

/**
 * A realm's sign-in by a code received by e-mail (2.14): how long a code lasts, and its e-mail.
 */
final readonly class CodeSignInSettings
{
    /**
     * @param string $ttl how long a code lasts, as `DateTimeImmutable::modify()` reads it (`10 minutes`)
     */
    public function __construct(
        public string $ttl,
        public string $htmlTemplate,
        public string $textTemplate,
        public string $subject,
    ) {
    }
}
