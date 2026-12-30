<?php declare(strict_types=1);

namespace Grav\Plugin\Login\Tests\Unit;

use Grav\Common\Grav;
use Grav\Plugin\Login\Controller;
use Grav\Plugin\Login\Login;
use Grav\Plugin\Login\RateLimiter;
use PHPUnit\Framework\TestCase;

/**
 * The site's reset form follows `system.pwd_regex` like every other new password, and a refused
 * password leaves the reset link usable.
 * Needs Grav core's classes: run it with core's phpunit (../grav/vendor/bin/phpunit).
 */
final class ResetPasswordPolicyTest extends TestCase
{
    protected function setUp(): void
    {
        if (!class_exists(Grav::class)) {
            self::markTestSkipped('Needs Grav core on the autoloader.');
        }
    }

    protected function tearDown(): void
    {
        if (class_exists(Grav::class)) {
            (new \ReflectionProperty(Grav::class, 'instance'))->setValue(null, null);
        }
    }

    public function testAWeakPasswordIsRefusedAndTheLinkKept(): void
    {
        [$redirect, $user] = $this->reset('x');

        self::assertSame('/reset_password/task:login.reset/token:abc123/user:editor', $redirect);
        self::assertStringStartsWith('abc123::', (string)$user->reset);
        self::assertSame(0, $user->saved);
    }

    public function testAPasswordThatFollowsThePolicyIsSaved(): void
    {
        [$redirect, $user] = $this->reset('Longer-Pass1');

        self::assertSame('/login', $redirect);
        self::assertFalse(isset($user->reset));
        self::assertSame('Longer-Pass1', $user->password);
        self::assertSame(1, $user->saved);
    }

    private function reset(string $password): array
    {
        $user = new class {
            public $username = 'editor';
            public $hashed_password = 'old';
            public $password;
            public $reset;
            public $saved = 0;

            public function exists(): bool
            {
                return true;
            }

            public function save(): void
            {
                $this->saved++;
            }
        };
        $user->reset = 'abc123::' . (time() + 60);

        $grav = new \ArrayObject([
            'config' => new class {
                public function get(string $key, $default = null)
                {
                    return $key === 'system.pwd_regex' ? '(?=.*\d)(?=.*[a-z])(?=.*[A-Z]).{8,}' : $default;
                }
            },
            'language' => new class {
                public function translate($key)
                {
                    return $key;
                }
            },
            'messages' => new class {
                public function add($message, $scope = null): void
                {
                }
            },
            'accounts' => new class ($user) {
                private $user;

                public function __construct($user)
                {
                    $this->user = $user;
                }

                public function find($name)
                {
                    return $this->user;
                }
            },
        ]);
        (new \ReflectionProperty(Grav::class, 'instance'))->setValue(null, $grav);

        $login = (new \ReflectionClass(ResetPolicyLogin::class))->newInstanceWithoutConstructor();
        $login->limiter = $this->createMock(RateLimiter::class);

        $controller = (new \ReflectionClass(Controller::class))->newInstanceWithoutConstructor();
        $controller->grav = $grav;
        (new \ReflectionProperty(Controller::class, 'login'))->setValue($controller, $login);
        (new \ReflectionProperty(Controller::class, 'post'))->setValue($controller, [
            'username' => 'editor', 'token' => 'abc123', 'password' => $password,
        ]);

        $controller->taskReset();

        return [$controller->getRedirect()[0], $user];
    }
}

final class ResetPolicyLogin extends Login
{
    public $limiter;

    public function getRateLimiter($context, $maxCount = null, $interval = null)
    {
        return $this->limiter;
    }

    public function getRoute(string $type, ?bool $enabled = null): ?string
    {
        return ['reset' => '/reset_password', 'login' => '/login'][$type] ?? null;
    }

    public function endOtherSessions($user, bool $keepCurrent = true, string $reason = 'password'): void
    {
    }
}
