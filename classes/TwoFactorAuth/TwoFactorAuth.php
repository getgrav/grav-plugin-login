<?php

/**
 * @package    Grav\Plugin\Login
 *
 * @copyright  Copyright (C) 2014 - 2021 RocketTheme, LLC. All rights reserved.
 * @license    MIT License; see LICENSE file for details.
 */

namespace Grav\Plugin\Login\TwoFactorAuth;

use Grav\Common\Grav;
use Grav\Common\HTTP\Client;
use Grav\Common\Utils;
use RobThree\Auth\TwoFactorAuth as Auth;
use RobThree\Auth\TwoFactorAuthException;
use Symfony\Contracts\HttpClient\Exception\ClientExceptionInterface;
use Symfony\Contracts\HttpClient\Exception\RedirectionExceptionInterface;
use Symfony\Contracts\HttpClient\Exception\ServerExceptionInterface;
use Symfony\Contracts\HttpClient\Exception\TransportExceptionInterface;

/**
 * Class TwoFactorAuth
 * @package Grav\Plugin\Login\RememberMe
 */
class TwoFactorAuth
{
    /** The code settings every enrolled authenticator app was given: changing one breaks them all. */
    private const DIGITS = 6;
    private const PERIOD = 30;
    private const ALGORITHM = 'sha1';

    protected $twoFa;

    /**
     * TwoFactorAuth constructor.
     * @throws TwoFactorAuthException
     */
    public function __construct()
    {
        $this->twoFa = new Auth('Grav', self::DIGITS, self::PERIOD, self::ALGORITHM, new BaconQrProvider);
    }

    /**
     * @return Auth
     */
    public function get2FA()
    {
        return $this->twoFa;
    }

    /**
     * @param int $bits
     * @return string
     * @throws TwoFactorAuthException
     */
    public function createSecret($bits = 160)
    {
        return $this->twoFa->createSecret($bits);
    }

    /**
     * @param string $secret
     * @param string $code
     * @return bool
     */
    public function verifyCode($secret, $code)
    {
        if (!$secret || !$code) {
            return false;
        }

        $secret = str_replace(' ', '', $secret);

        return $this->twoFa->verifyCode($secret, $code);
    }

    /**
     * @param string $username
     * @param string $secret
     * @return string
     * @throws TwoFactorAuthException
     */
    public function getQrImageData($username, $secret)
    {
        [$auth, $label] = $this->qrAuth($username);

        return $auth->getQRCodeImageAsDataUri($label, str_replace(' ', '', $secret));
    }

    /**
     * The otpauth:// URI the QR code from getQrImageData() holds.
     *
     * @param string $username
     * @param string $secret
     * @return string
     * @throws TwoFactorAuthException
     */
    public function getQrText($username, $secret)
    {
        [$auth, $label] = $this->qrAuth($username);

        return $auth->getQRText($label, str_replace(' ', '', $secret));
    }

    /**
     * An authenticator app names the account from the QR code's issuer and label (Key URI Format: label
     * `issuer:account`, plus `issuer=`). The issuer is the site's title, or its host when it has none, and the
     * account is the username. The name plays no part in checking codes, so apps already set up keep working.
     *
     * @param string $username
     * @return array{0: Auth, 1: string}
     * @throws TwoFactorAuthException
     */
    protected function qrAuth($username): array
    {
        $grav = Grav::instance();
        $issuer = static::qrName((string)$grav['config']->get('site.title'))
            ?: static::qrName((string)$grav['uri']->host())
            ?: 'Grav';

        return [
            new Auth($issuer, self::DIGITS, self::PERIOD, self::ALGORITHM, new BaconQrProvider),
            $issuer . ':' . static::qrName((string)$username),
        ];
    }

    /**
     * A colon separates the issuer from the account in the label, so neither can hold one.
     */
    protected static function qrName(string $name): string
    {
        return trim(str_replace(':', '', $name));
    }

    /**
     * @param string $yubikey_id
     * @param string $otp
     * @return bool
     */
    public function verifyYubikeyOTP(string $yubikey_id, string $otp): bool
    {
        // Quick sanity check
        if (!$yubikey_id || !$otp || !Utils::startsWith($otp, $yubikey_id)) {
            return false;
        }

        $api_url = "https://api.yubico.com/wsapi/2.0/verify?id=1&otp=%s&nonce=%s";
        $client = Client::getClient();

        $url = sprintf($api_url, $otp, Utils::getNonce('yubikey'));

        try {
            $response = $client->request('GET', $url);
            if ($response->getStatusCode() === 200) {
                $content = $response->getContent();
                if (Utils::contains($content, 'status=OK')) {
                    return true;
                }
            }
        } catch (TransportExceptionInterface|ClientExceptionInterface|RedirectionExceptionInterface|ServerExceptionInterface $e) {
            return false;
        }

        return false;
    }
}
