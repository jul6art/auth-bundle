<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Tests\Api;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmA\Account;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmB;
use Jul6Art\AuthBundle\Tests\Api\Fixtures\RealmB\LoginRecord;
use Psr\Cache\CacheItemPoolInterface;
use Symfony\Bundle\FrameworkBundle\KernelBrowser;
use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;
use Symfony\Component\Clock\Test\ClockSensitiveTrait;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\Mime\Email;

/**
 * The sign-in by a code received by e-mail (2.14): a realm that enables it sends a six-digit code to an address, and
 * the code — once, within ten minutes, five tries at most — signs the account in, with the cookies of any sign-in.
 * Asked for an address it does not know, it answers the same; once proved, the address becomes an account if the
 * application provisions one. A realm that does not enable it answers 404.
 */
final class CodeSignInTest extends WebTestCase
{
    use ClockSensitiveTrait;

    private const string EMAIL = 'someone@example.test';

    private KernelBrowser $client;

    public function testAKnownAccountSignsInWithTheCodeItReceived(): void
    {
        $this->start();

        $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        self::assertResponseStatusCodeSame(202);
        self::assertSame(['status' => 'status.code.sent'], $this->body());
        $code = $this->codeSentTo(self::EMAIL);

        $this->json('b', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => $code]);
        self::assertResponseIsSuccessful();
        self::assertSame(['status' => 'status.signed_in'], $this->body());
        self::assertNotNull($this->cookie('__Host-access_token'));
        self::assertNotNull($this->cookie('refresh_token'));
        self::assertSame(1, $this->rows(LoginRecord::class));
    }

    public function testACodeServesOnce(): void
    {
        $this->start();
        $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        $code = $this->codeSentTo(self::EMAIL);

        $this->json('b', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => $code]);
        self::assertResponseIsSuccessful();
        $this->json('b', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => $code]);
        self::assertResponseStatusCodeSame(401);
        self::assertSame(['error' => 'error.code.invalid'], $this->body());
    }

    public function testFiveWrongCodesSpendTheRightOne(): void
    {
        $this->start();
        $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        $code = $this->codeSentTo(self::EMAIL);
        $wrong = '000000' === $code ? '111111' : '000000';

        for ($try = 0; $try < 5; ++$try) {
            $this->json('b', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => $wrong]);
            self::assertResponseStatusCodeSame(401);
        }
        $this->json('b', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => $code]);
        self::assertResponseStatusCodeSame(401);
        self::assertNull($this->cookie('__Host-access_token'));
    }

    public function testACodeLastsTenMinutes(): void
    {
        $this->start();
        self::mockTime('2026-12-19 10:00:00');
        $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        $code = $this->codeSentTo(self::EMAIL);

        self::mockTime('2026-12-19 10:10:01');
        $this->json('b', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => $code]);
        self::assertResponseStatusCodeSame(401);
    }

    public function testANewCodeReplacesThePreviousOne(): void
    {
        $this->start();
        $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        $first = $this->codeSentTo(self::EMAIL);
        $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        $second = $this->codeSentTo(self::EMAIL);

        if ($first !== $second) {
            $this->json('b', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => $first]);
            self::assertResponseStatusCodeSame(401);
        }
        $this->json('b', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => $second]);
        self::assertResponseIsSuccessful();
    }

    public function testAnUnknownAddressGetsTheSameAnswerAndAnAccountOnceItProvedIt(): void
    {
        $this->start();

        $this->json('b', 'POST', '/api/login/code', ['email' => 'new@example.test', 'locale' => 'fr']);
        self::assertResponseStatusCodeSame(202);
        self::assertSame(['status' => 'status.code.sent'], $this->body());
        $code = $this->codeSentTo('new@example.test');
        self::assertSame(1, $this->rows(RealmB\Account::class), 'Nothing is created before the address proves it is its own.');

        $this->json('b', 'POST', '/api/login/code/verify', ['email' => 'new@example.test', 'code' => $code]);
        self::assertResponseIsSuccessful();
        self::assertSame(['status' => 'status.signed_in', 'created' => true], $this->body());
        self::assertSame(2, $this->rows(RealmB\Account::class));
    }

    public function testAnAccountThatDoesNotSignInByCodeGetsNoCodeAndTheSameAnswer(): void
    {
        $this->start(refuseCode: true);

        $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        self::assertResponseStatusCodeSame(202);
        self::assertSame(['status' => 'status.code.sent'], $this->body());
        self::assertSame([], $this->emailsTo(self::EMAIL));
    }

    public function testTheCodesAskedForAnAddressAreCounted(): void
    {
        $this->start();

        for ($ask = 0; $ask < 5; ++$ask) {
            $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
            self::assertResponseStatusCodeSame(202);
        }
        $this->json('b', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        self::assertResponseStatusCodeSame(429);
        self::assertSame(['error' => 'error.login.too_many_attempts'], $this->body());
    }

    public function testARealmThatDoesNotEnableItAnswersNotFound(): void
    {
        $this->start();

        $this->json('a', 'POST', '/api/login/code', ['email' => self::EMAIL]);
        self::assertResponseStatusCodeSame(404);
        $this->json('a', 'POST', '/api/login/code/verify', ['email' => self::EMAIL, 'code' => '123456']);
        self::assertResponseStatusCodeSame(404);
    }

    /**
     * @param array<string, mixed> $options
     */
    #[\Override]
    protected static function createKernel(array $options = []): KernelInterface
    {
        return new ApiTestKernel(false, false, false, true);
    }

    /**
     * A fresh pair of bases, the same address in both realms; the codes and their counters forgotten.
     */
    private function start(bool $refuseCode = false): void
    {
        $this->client = self::createClient();
        $this->client->disableReboot();

        foreach (['auth.sign_in_codes.cache', 'auth.two_factor_throttling.cache'] as $pool) {
            $cache = self::getContainer()->get($pool);
            self::assertInstanceOf(CacheItemPoolInterface::class, $cache);
            $cache->clear();
        }

        $accountB = new RealmB\Account(self::EMAIL, 'Someone');
        if ($refuseCode) {
            $accountB->refuseCode();
        }
        foreach (['a' => new Account(self::EMAIL, 'Someone'), 'b' => $accountB] as $realm => $account) {
            $manager = $this->manager($realm);
            $tool = new SchemaTool($manager);
            $metadata = $manager->getMetadataFactory()->getAllMetadata();
            $tool->dropSchema($metadata);
            $tool->createSchema($metadata);
            $manager->persist($account);
            $manager->flush();
        }
    }

    /**
     * The code the last e-mail to this address carries.
     */
    private function codeSentTo(string $address): string
    {
        $emails = $this->emailsTo($address);
        self::assertNotSame([], $emails, 'An e-mail went to '.$address.'.');
        $email = end($emails);
        self::assertSame(1, preg_match('/\b(\d{6})\b/', (string) $email->getTextBody(), $match), 'The e-mail carries a six-digit code.');
        self::assertSame('no-reply@b.test', $email->getFrom()[0]->getAddress());

        return $match[1];
    }

    /**
     * @return list<Email>
     */
    private function emailsTo(string $address): array
    {
        return array_values(array_filter(
            self::getMailerMessages(),
            static fn (object $message): bool => $message instanceof Email && $address === $message->getTo()[0]->getAddress(),
        ));
    }

    /**
     * @param array<string, mixed> $payload
     */
    private function json(string $realm, string $method, string $path, array $payload): void
    {
        $this->client->request($method, 'https://'.$realm.'.test'.$path, server: ['CONTENT_TYPE' => 'application/json', 'HTTP_ACCEPT' => 'application/json'], content: json_encode($payload, \JSON_THROW_ON_ERROR));
    }

    /**
     * @return array<mixed>
     */
    private function body(): array
    {
        $body = json_decode((string) $this->client->getResponse()->getContent(), true);

        return \is_array($body) ? $body : [];
    }

    private function cookie(string $name): ?string
    {
        foreach ($this->client->getResponse()->headers->getCookies() as $cookie) {
            if ($name === $cookie->getName() && !$cookie->isCleared() && null !== $cookie->getValue()) {
                return $cookie->getValue();
            }
        }

        return null;
    }

    /**
     * @param class-string $class
     */
    private function rows(string $class): int
    {
        $manager = $this->manager('b');
        $manager->clear();

        return $manager->getRepository($class)->count([]);
    }

    private function manager(string $realm): EntityManagerInterface
    {
        $manager = self::getContainer()->get('doctrine.orm.'.$realm.'_entity_manager');
        self::assertInstanceOf(EntityManagerInterface::class, $manager);

        return $manager;
    }
}
