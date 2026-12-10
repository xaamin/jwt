<?php

use Xaamin\Jwt\Native\Jwt;
use PHPUnit\Framework\TestCase;
use Xaamin\Jwt\Support\Date;

class NativeFacadeTest extends TestCase
{
    public function testLeewayIsReadFromTheLeewayOption(): void
    {
        $config = require __DIR__ . '/../config/jwt.php';

        $config['secret'] = 'secret';
        $config['leeway'] = 30;
        $config['refresh_ttl'] = 20160;

        Jwt::setConfig($config);
        Jwt::encode(['sub' => '543f7a76-d7ff-4f23-80d3-d719ff4fe190']);

        $this->assertSame(30, Date::$leeway);
    }

    public function testSecretOptionIsUsedForHmac(): void
    {
        $config = require __DIR__ . '/../config/jwt.php';

        $config['algorithm'] = 'HS256';
        $config['secret'] = 'secret';

        Jwt::setConfig($config);

        $this->assertTrue(Jwt::check((string) Jwt::encode(['sub' => '543f7a76-d7ff-4f23-80d3-d719ff4fe190'])));
    }
}
