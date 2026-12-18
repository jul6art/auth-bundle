<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmB;

use Doctrine\ORM\Mapping as ORM;
use Jul6Art\AuthBundle\Api\Account\CodeSignInAccountInterface;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\Shared\AbstractAccount;

#[ORM\Entity]
#[ORM\Table(name: 'account')]
class Account extends AbstractAccount implements CodeSignInAccountInterface
{
    /** Whether it signs in with a code received by e-mail, where realm B enables it. */
    #[ORM\Column(options: ['default' => true])]
    private bool $byCode = true;

    #[\Override]
    public function signsInByCode(): bool
    {
        return $this->byCode;
    }

    public function refuseCode(): static
    {
        $this->byCode = false;

        return $this;
    }
}
