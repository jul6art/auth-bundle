<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Tests\Api\Unit;

use Doctrine\Persistence\ManagerRegistry;
use Doctrine\Persistence\ObjectManager;
use Doctrine\Persistence\ObjectRepository;
use Jul6Art\AuthBundle\Api\Realm\Realms;
use Jul6Art\AuthBundle\Api\Security\RealmResetPasswordRequests;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmA\Account;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmA\LoginRecord;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmA\RefreshToken;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmA\ResetPasswordRequest;
use PHPUnit\Framework\Attributes\CoversClass;
use PHPUnit\Framework\TestCase;
use Symfony\Bundle\SecurityBundle\Security;
use Symfony\Bundle\SecurityBundle\Security\FirewallConfig;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\RequestStack;
use SymfonyCasts\Bundle\ResetPassword\Persistence\ResetPasswordRequestRepositoryInterface;

#[CoversClass(RealmResetPasswordRequests::class)]
final class RealmResetPasswordRequestsTest extends TestCase
{
    /**
     * The context of generateResetToken() (reset-password-bundle 1.28) reaches the application's repository. One written
     * before it takes four arguments, and gets four as long as nobody gives a context.
     */
    public function testTheContextReachesTheRepositoryOfTheRealm(): void
    {
        $account = new Account('a@example.test', 'A');
        $expiresAt = new \DateTimeImmutable('2027-01-01');
        $calls = [];

        $repository = self::createStubForIntersectionOfInterfaces([ObjectRepository::class, ResetPasswordRequestRepositoryInterface::class]);
        $repository->method('createResetPasswordRequest')->willReturnCallback(static function (mixed ...$arguments) use (&$calls, $account, $expiresAt): ResetPasswordRequest {
            $calls[] = $arguments;

            return new ResetPasswordRequest($account, $expiresAt, 'selector', 'hash');
        });

        $manager = self::createStub(ObjectManager::class);
        $manager->method('getRepository')->willReturn($repository);
        $registry = self::createStub(ManagerRegistry::class);
        $registry->method('getManagerForClass')->willReturn($manager);

        $requests = new RealmResetPasswordRequests($this->realms(), $registry);
        $requests->createResetPasswordRequest($account, $expiresAt, 'selector', 'hash');
        $requests->createResetPasswordRequest($account, $expiresAt, 'selector', 'hash', ['reason' => 'invitation']);

        self::assertSame([
            [$account, $expiresAt, 'selector', 'hash'],
            [$account, $expiresAt, 'selector', 'hash', ['reason' => 'invitation']],
        ], $calls);
    }

    private function realms(): Realms
    {
        $security = self::createStub(Security::class);
        $security->method('getFirewallConfig')->willReturn(new FirewallConfig('a_api', 'security.user_checker'));
        $stack = new RequestStack([new Request()]);

        return new Realms(['a' => [
            'firewalls' => ['a_api'],
            'user_class' => Account::class,
            'login_record_class' => LoginRecord::class,
            'refresh_token_class' => RefreshToken::class,
            'reset_password_request_class' => ResetPasswordRequest::class,
            'issuer' => 'Realm A',
            'mail' => ['from' => 'no-reply@a.test', 'reset_links' => ['en' => 'https://a.test/{token}'], 'html_template' => 'html', 'text_template' => 'text', 'subject' => 'subject', 'translation_domain' => 'domain'],
        ]], $security, $stack);
    }
}
