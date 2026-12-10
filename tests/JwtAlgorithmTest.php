<?php

use Xaamin\Jwt\Jwt;
use PHPUnit\Framework\TestCase;
use Xaamin\Jwt\Signer\Native;
use Xaamin\Jwt\Support\Base64;
use Xaamin\Jwt\Exceptions\TokenInvalidException;
use Xaamin\Jwt\Exceptions\TokenInvalidSignatureException;

class JwtAlgorithmTest extends TestCase
{
    /**
     * @param string|null $secret
     */
    protected function rsaJwt($secret = null): Jwt
    {
        $keys = [
            'private' => __DIR__ . '/../demo/keys/private_key.pem',
            'public' => __DIR__ . '/../demo/keys/public_key.pem'
        ];

        return new Jwt(new Native($secret, 'RS512', $keys));
    }

    /**
     * @param array<string,mixed> $header
     * @param string $key
     */
    protected function forgeHmacToken(array $header, $key): string
    {
        $now = time();

        $segments = [
            Base64::encode(strval(json_encode($header))),
            Base64::encode(strval(json_encode([
                'iss' => 'attacker',
                'sub' => 'admin',
                'jti' => 'forged',
                'iat' => $now,
                'nbf' => $now,
                'exp' => $now + 3600,
            ]))),
        ];

        $segments[] = Base64::encode(hash_hmac('sha256', implode('.', $segments), $key, true));

        return implode('.', $segments);
    }

    public function testRejectsHmacTokenSignedWithThePassphraseWhenUsingRsa(): void
    {
        $passphrase = 'private-key-passphrase';
        $jwt = $this->rsaJwt($passphrase);

        $this->expectException(TokenInvalidException::class);

        $jwt->checkOrFail($this->forgeHmacToken(['typ' => 'JWT', 'alg' => 'HS256'], $passphrase));
    }

    public function testRejectsHmacTokenWithJwtExceptionWhenNoSecretIsConfigured(): void
    {
        $jwt = $this->rsaJwt();

        $this->expectException(TokenInvalidException::class);

        $jwt->checkOrFail($this->forgeHmacToken(['typ' => 'JWT', 'alg' => 'HS256'], 'whatever'));
    }

    public function testCheckReturnsFalseForTokenWithAnotherAlgorithm(): void
    {
        $jwt = $this->rsaJwt();

        $this->assertFalse($jwt->check($this->forgeHmacToken(['typ' => 'JWT', 'alg' => 'HS256'], 'whatever')));
    }

    public function testRejectsTokenWithNonStringAlgorithm(): void
    {
        $jwt = $this->rsaJwt();

        $this->expectException(TokenInvalidException::class);

        $jwt->checkOrFail($this->forgeHmacToken(['typ' => 'JWT', 'alg' => ['RS512']], 'whatever'));
    }

    public function testDecodeDoesNotChangeTheSignerAlgorithm(): void
    {
        $jwt = $this->rsaJwt('private-key-passphrase');

        $this->assertFalse($jwt->check($this->forgeHmacToken(['typ' => 'JWT', 'alg' => 'HS256'], 'whatever')));

        $token = $jwt->encode(['sub' => '543f7a76-d7ff-4f23-80d3-d719ff4fe190']);

        $this->assertSame('RS512', $token->getHeader()['alg']);
        $this->assertTrue($jwt->check((string) $token));
    }

    public function testRejectsTamperedHmacSignature(): void
    {
        $jwt = new Jwt(new Native('secret', 'HS256'));
        $token = $jwt->encode(['sub' => '543f7a76-d7ff-4f23-80d3-d719ff4fe190']);

        $segments = explode('.', (string) $token);
        $segments[2] = Base64::encode(str_repeat("\0", 32));

        $this->expectException(TokenInvalidSignatureException::class);

        $jwt->decode(implode('.', $segments));
    }

    public function testRejectsNonNumericTimestamps(): void
    {
        $jwt = new Jwt(new Native('secret', 'HS256'));
        $now = time();

        $segments = [
            Base64::encode(strval(json_encode(['typ' => 'JWT', 'alg' => 'HS256']))),
            Base64::encode(strval(json_encode([
                'iss' => 'issuer',
                'sub' => 'user',
                'jti' => 'id',
                'iat' => $now,
                'nbf' => 'not-a-date',
                'exp' => $now + 3600,
            ]))),
        ];
        $segments[] = Base64::encode(hash_hmac('sha256', implode('.', $segments), 'secret', true));

        $this->expectException(TokenInvalidException::class);

        $jwt->checkOrFail(implode('.', $segments));
    }
}
