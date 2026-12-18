<?php

declare(strict_types=1);

namespace Jul6Art\AuthBundle\Api\Controller;

use Jul6Art\AuthBundle\Api\CodeSignIn\CodeSignIn;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\HttpKernel\Attribute\AsController;
use Symfony\Component\Routing\Attribute\Route;
use Symfony\Component\Security\Core\Authorization\Voter\AuthenticatedVoter;
use Symfony\Component\Security\Http\Attribute\IsGranted;

/**
 * The sign-in by a code received by e-mail ({@see CodeSignIn}): ask for a code, then give it back. Without a realm
 * that enables it, both answer 404.
 */
#[AsController]
final readonly class CodeSignInController
{
    public function __construct(
        private CodeSignIn $signIn,
    ) {
    }

    #[Route('/api/login/code', name: 'auth_login_code', methods: ['POST'])]
    #[IsGranted(AuthenticatedVoter::PUBLIC_ACCESS)]
    public function request(Request $request): Response
    {
        return $this->signIn->request($request);
    }

    #[Route('/api/login/code/verify', name: 'auth_login_code_verify', methods: ['POST'])]
    #[IsGranted(AuthenticatedVoter::PUBLIC_ACCESS)]
    public function verify(Request $request): Response
    {
        return $this->signIn->verify($request);
    }
}
