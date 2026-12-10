<?php

use Xaamin\Jwt\Token;
use Xaamin\Jwt\Native\Jwt;
use PHPUnit\Framework\TestCase;
use Xaamin\Jwt\Constants\JwtOptions;

class JwtRsaTest extends TestCase
{
    /** @var array<string,mixed> */
    protected $config = [];

    public function setUp(): void
    {
        $config = require __DIR__ . '/../config/jwt.php';

        $keys = [
            'private' => __DIR__ . '/../demo/keys/private_key.pem',
            'public' => __DIR__ . '/../demo/keys/public_key.pem'
        ];

        $config['algorithm'] = 'RS256';
        $config['keys'] = $keys;

        Jwt::setConfig($config);
        Jwt::setLeeway(JwtOptions::LEEWAY);

        $this->config = $config;
    }

    /**
     * @return array<string,array{string}>
     */
    public static function algorithms(): array
    {
        return [
            'RS256' => ['RS256'],
            'RS384' => ['RS384'],
            'RS512' => ['RS512'],
        ];
    }

    /**
     * @dataProvider algorithms
     */
    public function testCreateAndDecodeTokenWithRsa(string $algorithm): void
    {
        Jwt::setConfig(['algorithm' => $algorithm] + $this->config);

        $token = Jwt::encode(['sub' => '543f7a76-d7ff-4f23-80d3-d719ff4fe190']);

        $this->assertInstanceOf(Token::class, $token);
        $this->assertSame($algorithm, $token->getHeader()['alg']);
        $decoded = Jwt::decode((string) $token);

        $this->assertSame('543f7a76-d7ff-4f23-80d3-d719ff4fe190', $decoded->sub); // @phpstan-ignore-line
    }

    public function testPassphraseInKeysConfigIsNotTreatedAsAKey(): void
    {
        $config = $this->config;
        $config['algorithm'] = 'HS256';
        $config['passphrase'] = 'secret';
        $config['keys'] = ['public' => null, 'private' => null, 'passphrase' => 'key-passphrase'];

        Jwt::setConfig($config);

        $this->assertTrue(Jwt::check((string) Jwt::encode(['sub' => '543f7a76-d7ff-4f23-80d3-d719ff4fe190'])));
    }
}
