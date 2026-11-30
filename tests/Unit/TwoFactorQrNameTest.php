<?php declare(strict_types=1);

namespace Grav\Plugin\Login\Tests\Unit;

use Grav\Common\Grav;
use Grav\Plugin\Login\TwoFactorAuth\BaconQrProvider;
use Grav\Plugin\Login\TwoFactorAuth\TwoFactorAuth;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

/**
 * The 2FA QR code names the account in the authenticator app as the site (issuer) and the username (account),
 * and the name plays no part in checking codes.
 * Needs Grav core's classes: run it with core's phpunit (../grav/vendor/bin/phpunit).
 */
final class TwoFactorQrNameTest extends TestCase
{
    private const SECRET = 'JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP';

    public static function setUpBeforeClass(): void
    {
        if (!class_exists(Grav::class)) {
            self::markTestSkipped('Needs Grav core on the autoloader.');
        }
    }

    protected function tearDown(): void
    {
        (new \ReflectionProperty(Grav::class, 'instance'))->setValue(null, null);
    }

    /**
     * @return array<string, array{0: string|null, 1: string, 2: string, 3: string}>
     */
    public static function sites(): array
    {
        return [
            'site title as the issuer'        => ['My Site', 'example.com', 'admin', 'My%20Site'],
            'colon in the title is dropped'   => ['Acme: Docs', 'docs.acme.test', 'jdoe', 'Acme%20Docs'],
            'host when the title is empty'    => ['', 'shop.example.org', 'andy', 'shop.example.org'],
            'host when there is no title'     => [null, 'shop.example.org', 'andy', 'shop.example.org'],
            'Grav when neither is known'      => ['', '', 'andy', 'Grav'],
        ];
    }

    #[DataProvider('sites')]
    public function testTheQrCodeNamesTheSiteAndTheUsername(?string $title, string $host, string $username, string $issuer): void
    {
        $this->standInGrav($title, $host);

        self::assertSame(
            'otpauth://totp/' . $issuer . '%3A' . $username
            . '?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=' . $issuer . '&period=30&algorithm=SHA1&digits=6',
            (new TwoFactorAuth())->getQrText($username, self::SECRET)
        );
    }

    public function testTheImageHoldsTheSameText(): void
    {
        $this->standInGrav('My Site', 'example.com');
        $twoFa = new TwoFactorAuth();

        $svg = (new BaconQrProvider())->getQRCodeImage($twoFa->getQrText('admin', self::SECRET), 200);

        self::assertSame('data:image/svg+xml;base64,' . base64_encode($svg), $twoFa->getQrImageData('admin', self::SECRET));
    }

    public function testCodesCheckOutWhateverTheSiteIsCalled(): void
    {
        $this->standInGrav('Renamed Site', 'example.com');
        $twoFa = new TwoFactorAuth();
        $code = $twoFa->get2FA()->getCode(str_replace(' ', '', self::SECRET));

        self::assertTrue($twoFa->verifyCode(self::SECRET, $code));
    }

    /**
     * Stand a stub in for Grav::instance(), which booting would give error handlers.
     */
    private function standInGrav(?string $title, string $host): void
    {
        $grav = new \ArrayObject([
            'config' => new class($title) {
                private $title;

                public function __construct(?string $title)
                {
                    $this->title = $title;
                }

                public function get(string $key, $default = null)
                {
                    return $key === 'site.title' ? $this->title : $default;
                }
            },
            'uri' => new class($host) {
                private $host;

                public function __construct(string $host)
                {
                    $this->host = $host;
                }

                public function host()
                {
                    return $this->host;
                }
            },
        ]);

        (new \ReflectionProperty(Grav::class, 'instance'))->setValue(null, $grav);
    }
}
