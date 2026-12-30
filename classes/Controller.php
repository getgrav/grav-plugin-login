<?php

/**
 * @package    Grav\Plugin\Login
 *
 * @copyright  Copyright (C) 2014 - 2021 RocketTheme, LLC. All rights reserved.
 * @license    MIT License; see LICENSE file for details.
 */

namespace Grav\Plugin\Login;

use Grav\Common\Config\Config;
use Grav\Common\Flex\Types\Users\UserObject;
use Grav\Common\Grav;
use Grav\Common\Language\Language;
use Grav\Common\Page\Pages;
use Grav\Common\Uri;
use Grav\Common\User\Interfaces\UserCollectionInterface;
use Grav\Common\User\Interfaces\UserInterface;
use Grav\Plugin\Email\Utils as EmailUtils;
use Grav\Plugin\Form\Forms;
use Grav\Plugin\Login\Events\UserLoginEvent;
use Grav\Plugin\Login\Invitations\Invitation;
use Grav\Plugin\Login\Invitations\Invitations;
use Grav\Plugin\Login\TwoFactorAuth\TwoFactorAuth;
use Grav\Plugin\LoginPlugin;
use RocketTheme\Toolbox\Event\Event;
use RocketTheme\Toolbox\Session\Message;

/**
 * Class Controller
 * @package Grav\Plugin\Login
 */
class Controller
{
    /**
     * @var Grav
     */
    public $grav;

    /**
     * @var string
     */
    public $action;

    /**
     * @var array
     */
    public $post;

    /**
     * @var string
     */
    protected $redirect;

    /**
     * @var int
     */
    protected $redirectCode;

    /**
     * @var string
     */
    protected $prefix = 'task';

    /**
     * @var Login
     */
    protected $login;

    /**
     * @param Grav   $grav
     * @param string $action
     * @param array  $post
     */
    public function __construct(Grav $grav, $action, $post = null)
    {
        $this->grav = $grav;
        $this->action = $action;
        $this->login = $this->grav['login'];
        $this->post = $post ? $this->getPost($post) : [];
    }

    /**
     * Performs an action.
     * @throws \RuntimeException
     */
    public function execute()
    {
        $messages = $this->grav['messages'];

        // Set redirect if available.
        $redirect = $this->post['_redirect'] ?? null;
        unset($this->post['_redirect']);

        $success = false;
        $method = $this->prefix . ucfirst($this->action);

        if (!method_exists($this, $method)) {
            throw new \RuntimeException('Page Not Found', 404);
        }

        try {
            $success = $this->{$method}();
        } catch (\RuntimeException $e) {
            // Messages are printed as HTML, and some carry text a user chose (a username, a parser error).
            $messages->add(htmlspecialchars($e->getMessage(), ENT_QUOTES | ENT_HTML5, 'UTF-8'), 'error');
            $this->grav['log']->error('plugin.login: '. $e->getMessage());
        }

        // Never honor a client-supplied `_redirect` that points off-site. This
        // closes the open-redirect across every login task (e.g. `twofa_cancel`,
        // which returns without setting its own redirect), not just the one that
        // was reported. Server-side redirects set by a task are unaffected.
        if (!$this->redirect && $redirect && !Uri::isExternal($redirect)) {
            $this->setRedirect($redirect, 303);
        }

        return $success;
    }

    /**
     * Handle login.
     *
     * @return bool True if the action was performed.
     */
    public function taskLogin()
    {
        /** @var Language $t */
        $t = $this->grav['language'];

        /** @var Message $messages */
        $messages = $this->grav['messages'];

        // Remove login nonce from the form.
        $form = array_diff_key($this->post, ['login-form-nonce' => true]);

        // An account that has set up two-factor is always asked for its code.
        // `plugins.login.twofa_enabled` only decides whether the profile page
        // offers the setup, the same rule the API sign-in follows.
        $event = $this->login->login($form, ['rate_limit' => true, 'remember_me' => true, 'twofa' => true], ['return_event' => true]);
        $user = $event->getUser();

        $login_redirect = $this->login->getRoute('after_login');

        if ($user->authenticated) {
            if ($user->authorized) {
                $event->defMessage('PLUGIN_LOGIN.LOGIN_SUCCESSFUL', 'info');

                $event->defRedirect(
                    $this->grav['session']->redirect_after_login ?:
                        $login_redirect ?: $this->grav['uri']->referrer('/', '', true)
                );
            } else {
                $redirect_to_login = $this->grav['config']->get('plugins.login.redirect_to_login');
                $redirect_route = $redirect_to_login ? $this->login->getRoute('login') : null;
                $event->defRedirect($redirect_route ?? $this->grav['uri']->referrer('/', '', true));
            }
        } else {
            if ($user->authorized) {
                $event->defMessage('PLUGIN_LOGIN.ACCESS_DENIED', 'error');

                $event->defRedirect($this->login->getRoute('unauthorized') ?? '/');
            } else {
                $event->defMessage('PLUGIN_LOGIN.LOGIN_FAILED', 'error');
            }
        }

        $message = $event->getMessage();
        if ($message) {
            $messages->add($t->translate($message), $event->getMessageType());
        }

        $redirect = $event->getRedirect();
        if ($redirect) {
            $this->setRedirect($redirect, $event->getRedirectCode());
        }

        return true;
    }

    public function taskTwoFa()
    {
        /** @var Config $config */
        $config = $this->grav['config'];

        /** @var Language $t */
        $t = $this->grav['language'];

        /** @var Message $messages */
        $messages = $this->grav['messages'];

        $twoFa = $this->login->twoFactorAuth();
        $user = $this->grav['user'];

        $code = $this->post['2fa_code'] ?? null;
        $secret = $user->twofa_secret ?? null;
        $username = (string)$user->get('username');

        // Cap wrong codes. This uses its own counter, not login_attempts: that
        // one is cleared as soon as the password verifies, and re-doing the
        // password to obtain a fresh challenge is exactly what an attacker
        // guessing the code does on every cycle (GHSA-9j6w-2q6c-q3q8).
        // The attempt is counted before the code is checked, so codes sent at the same
        // moment can't all get past the limit; a right code clears the count again.
        $rateLimiter = $this->login->getRateLimiter('twofa_attempts');
        if (!$rateLimiter->attempt($username)) {
            $messages->add($t->translate(['PLUGIN_LOGIN.TOO_MANY_2FA_ATTEMPTS', $rateLimiter->getInterval()]), 'error');

            $user->authenticated = false;
            $user->authorized = false;
            $this->grav['session']->invalidate()->start();

            $this->setRedirect($this->login->getRoute('login') ?? '/', 303);

            return true;
        }

        $eventOptions = [
            'credentials' => ['username' => $user->get('username')],
            'options' => ['twofa' => true]
        ];

        // Attempt to authenticate the user.
        $event = new UserLoginEvent($eventOptions);
        $event->setUser($user);

        if (!$code || !$secret || !$twoFa->verifyCode($secret, $code)) {
            $event->setStatus(UserLoginEvent::AUTHENTICATION_FAILURE | UserLoginEvent::AUTHORIZATION_CHALLENGE);
            $event->setMessage($t->translate('PLUGIN_LOGIN.2FA_FAILED'),  'error');

            $this->grav->fireEvent('onUserLoginFailure', $event);

            // Make sure that event didn't mess up with the user authorization.
            $user = $event->getUser();
            $user->authenticated = false;
            $user->authorized = false;

            if (!$event->getRedirect()) {
                $redirect_to_login = $this->grav['config']->get('plugins.login.route_to_login');
                $login_route = $this->login->getRoute('login');

                $event->setRedirect(
                    $redirect_to_login && $login_route ? $login_route : $this->getCurrentRedirect(),
                    303
                );
            }
        } else {
            $rateLimiter->resetRateLimit($username);

            $event->setStatus(UserLoginEvent::AUTHENTICATION_SUCCESS | UserLoginEvent::AUTHORIZATION_CHALLENGE);
            $event->setMessage($t->translate('PLUGIN_LOGIN.LOGIN_SUCCESSFUL'),  'info');

            $this->grav->fireEvent('onUserLoginAuthorized', $event);

            // Make sure that event didn't mess up with the user authorization.
            $user = $event->getUser();
            $user->authenticated = $event->isSuccess();
            $user->authorized = !$event->isDelayed();

            if (!$event->getRedirect()) {
                $login_redirect = $this->login->getRoute('after_login');

                $event->setRedirect(
                    $this->grav['session']->redirect_after_login ?: $login_redirect ?: $this->grav['uri']->referrer('/', '', true),
                    303
                );
            }
        }

        /** @var Message $messages */
        $messages = $this->grav['messages'];
        $messages->add($event->getMessage(), $event->getMessageType());

        $redirect = $event->getRedirect() ?: $this->getCurrentRedirect();
        $this->setRedirect($redirect, $event->getRedirectCode());

        return true;
    }

    public function taskTwofa_cancel()
    {
        /** @var Config $config */
        $config = $this->grav['config'];

        /** @var Language $t */
        $t = $this->grav['language'];

        /** @var Message $messages */
        $messages = $this->grav['messages'];

        $user = $this->grav['user'];
        $eventOptions = [
            'credentials' => ['username' => $user->get('username')],
            'options' => ['twofa' => true]
        ];

        $event = new UserLoginEvent($eventOptions);

        $event->setStatus(UserLoginEvent::AUTHENTICATION_CANCELLED | UserLoginEvent::AUTHORIZATION_CHALLENGE);
        $event->setMessage($t->translate('PLUGIN_LOGIN.2FA_FAILED'),  'error');

        $this->grav->fireEvent('onUserLoginFailure', $event);

        // Make sure that event didn't mess up with the user authorization.
        $user = $event->getUser();
        $user->authenticated = false;
        $user->authorized = false;

        if (!$event->getRedirect()) {
            $redirect_to_login = $this->grav['config']->get('plugins.login.route_to_login');
            $login_route = $this->login->getRoute('login');

            $event->setRedirect(
                $redirect_to_login && $login_route ? $login_route : $this->getCurrentRedirect(),
                303
            );
        }

        return true;
    }

    /**
     * Handle logout.
     *
     * @return bool True if the action was performed.
     */
    public function taskLogout()
    {
        $event = $this->login->logout(['remember_me' => true], ['return_event' => true]);

        $message = $event->getMessage();
        if ($message) {
            /** @var Language $t */
            $t = $this->grav['language'];

            $messages = $this->grav['messages'];
            $messages->add($t->translate($message), $event->getMessageType());
        }

        $logout_redirect = $this->login->getRoute('after_logout');

        $redirect = $event->getRedirect() ?: $logout_redirect ?: $this->getCurrentRedirect();
        if ($redirect) {
            $this->setRedirect($redirect, $event->getRedirectCode());
        }

        $this->grav['session']->setFlashCookieObject(LoginPlugin::TMP_COOKIE_NAME, ['message' => $this->grav['language']->translate('PLUGIN_LOGIN.LOGGED_OUT'),
            'status' => 'info']);

        return true;
    }

    /**
     * Handle the email password recovery procedure.
     *
     * @return bool True if the action was performed.
     */
    protected function taskForgot()
    {
        /** @var Config $config */
        $config = $this->grav['config'];
        $data = $this->post;

        /** @var Language $language */
        $language = $this->grav['language'];
        $messages = $this->grav['messages'];

        // When the admin has opted into requiring a trusted host, refuse to
        // generate a reset link from the request Host while no canonical host
        // is configured. This fails closed at the exact point the spoofable
        // link would be created (GHSA-46jp-rc59-w2gc). The message is
        // deliberately generic so an unauthenticated requester learns nothing
        // about account existence or the site's configuration.
        if ($config->get('plugins.login.require_trusted_host', false) && !Email::isTrustedHostConfigured()) {
            $this->grav['log']->error('login: password reset refused because require_trusted_host is enabled but neither plugins.login.site_host nor system.custom_base_url is set.');
            $messages->add($language->translate('PLUGIN_LOGIN.FORGOT_TEMPORARILY_UNAVAILABLE'), 'error');
            $this->setRedirect($this->login->getRoute('forgot') ?? '/');

            return true;
        }

        /** @var UserCollectionInterface $users */
        $users = $this->grav['accounts'];
        $email = $data['email'] ?? '';

        // Sanitize $email
        $email = htmlspecialchars(strip_tags($email), ENT_QUOTES, 'UTF-8');

        // Find user if they exist
        $user = $users->find($email, ['email']);

        if ($user->exists()) {
            if (!isset($this->grav['Email'])) {
                $messages->add($language->translate('PLUGIN_LOGIN.FORGOT_EMAIL_NOT_CONFIGURED'), 'error');
                $this->setRedirect($this->login->getRoute('forgot') ?? '/');

                return true;
            }

            $from = $config->get('plugins.email.from');

            if (empty($from)) {
                $messages->add($language->translate('PLUGIN_LOGIN.FORGOT_EMAIL_NOT_CONFIGURED'), 'error');
                $this->setRedirect($this->login->getRoute('forgot') ?? '/');

                return true;
            }

            $userKey = $user->username;
            $rateLimiter = $this->login->getRateLimiter('pw_resets');
            $rateLimiter->registerRateLimitedAction($userKey);

            if ($rateLimiter->isRateLimited($userKey)) {
                $messages->add($language->translate(['PLUGIN_LOGIN.FORGOT_CANNOT_RESET_IT_IS_BLOCKED', $email, $rateLimiter->getInterval()]), 'error');
                $this->setRedirect($this->login->getRoute('login') ?? '/');

                return true;
            }

            try {
                $random_bytes = random_bytes(16);
            } catch (\Exception $e) {
                $random_bytes = mt_rand();
            }

            $token = md5(uniqid($random_bytes, true));
            $expire = time() + 86400; // 24 hours

            $user->reset = $token . '::' . $expire;
            $user->save();

            try {
                Email::sendResetPasswordEmail($user);

                $messages->add($language->translate('PLUGIN_LOGIN.FORGOT_INSTRUCTIONS_SENT_VIA_EMAIL'), 'info');
            } catch (\Exception $e) {
                $messages->add($language->translate('PLUGIN_LOGIN.FORGOT_FAILED_TO_EMAIL'), 'error');
            }
        } else {
            $messages->add($language->translate('PLUGIN_LOGIN.FORGOT_INSTRUCTIONS_SENT_VIA_EMAIL'), 'info');
        }


        $this->setRedirect($this->login->getRoute('login') ?? '/');

        return true;
    }

    /**
     * Handle sending one-time magic login links.
     *
     * Uses neutral responses for unknown/invalid emails while preserving explicit UX feedback
     * for operational errors such as rate limits or duplicate-email conflicts.
     *
     * @return bool True if the action was performed.
     */
    protected function taskMagicRequest()
    {
        /** @var Config $config */
        $config = $this->grav['config'];
        $data = $this->post;

        /** @var Language $language */
        $language = $this->grav['language'];
        $messages = $this->grav['messages'];

        $redirect = $config->get('plugins.login.magic_link.redirect_after_request');
        if (!$redirect) {
            $redirect = $this->login->getRoute('after_login') ?: '/';
        }

        $this->setRedirect($redirect);

        if (!$config->get('plugins.login.magic_link.enabled', false)) {
            $messages->add($language->translate('PLUGIN_LOGIN.MAGIC_LINK_SENT'), 'info');
            return true;
        }

        // The same check that lets the login page count Login by link as a login option.
        if (!$this->login->isMagicLinkAvailable()) {
            $messages->add($language->translate('PLUGIN_LOGIN.MAGIC_LINK_EMAIL_NOT_CONFIGURED'), 'error');
            $this->setRedirect($this->login->getRoute('magic') ?? '/');
            return true;
        }

        $email = $data['email'] ?? '';

        // Sanitize $email
        $email = htmlspecialchars(strip_tags((string)$email), ENT_QUOTES, 'UTF-8');

        // Register IP-based rate limiting regardless of account existence.
        $rateLimiter = $this->login->getRateLimiter('magic_links');
        $ipKey = $this->login->getIpKey();
        $rateLimiter->registerRateLimitedAction($ipKey, 'ip');

        if ($rateLimiter->isRateLimited($ipKey, 'ip')) {
            $messages->add($language->translate(['PLUGIN_LOGIN.MAGIC_LINK_RATE_LIMITED', $rateLimiter->getInterval()]), 'warning');
            return true;
        }

        if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
            // Neutral message for invalid / unknown emails to avoid user enumeration.
            $messages->add($language->translate('PLUGIN_LOGIN.MAGIC_LINK_SENT'), 'info');
            return true;
        }

        $matchedUsers = $this->findUsersByEmail($email);
        if (count($matchedUsers) > 1) {
            $this->grav['log']->warning(sprintf(
                'plugin.login: magic-link request blocked: duplicate email "%s" matches users [%s]',
                $email,
                implode(', ', array_keys($matchedUsers))
            ));
            $messages->add($language->translate('PLUGIN_LOGIN.MAGIC_LINK_EMAIL_NOT_UNIQUE'), 'error');
            $this->setRedirect($this->login->getRoute('magic') ?? '/');
            return true;
        }

        if (count($matchedUsers) === 0) {
            // Neutral message for unknown emails to avoid user enumeration.
            $messages->add($language->translate('PLUGIN_LOGIN.MAGIC_LINK_SENT'), 'info');
            return true;
        }

        /** @var UserInterface $user */
        $user = reset($matchedUsers);

        $userKey = (string)$user->username;
        $rateLimiter->registerRateLimitedAction($userKey);
        if ($rateLimiter->isRateLimited($userKey)) {
            $messages->add($language->translate(['PLUGIN_LOGIN.MAGIC_LINK_RATE_LIMITED', $rateLimiter->getInterval()]), 'warning');
            return true;
        }

        $state = (string)($user->state ?? '');
        $hasLoginAccess = $this->hasPreLoginSiteLoginAccess($user);
        $isActivated = empty($user->activation_token);
        $isEnabledState = ($state === '' || $state === 'enabled');
        if (!$hasLoginAccess || !$isActivated || !$isEnabledState) {
            $messages->add($language->translate('PLUGIN_LOGIN.MAGIC_LINK_SENT'), 'info');
            return true;
        }

        try {
            $token = bin2hex(random_bytes(32));
        } catch (\Throwable $e) {
            $this->grav['log']->error('plugin.login: failed to generate secure magic-link token: ' . $e->getMessage());
            $messages->add($language->translate('PLUGIN_LOGIN.EMAIL_SENDING_FAILURE'), 'error');
            $this->setRedirect($this->login->getRoute('magic') ?? '/');

            return true;
        }

        $hashed = hash('sha256', $token);
        $ttlMinutes = (int)$config->get('plugins.login.magic_link.ttl', 10);
        $expire = time() + max(1, $ttlMinutes) * 60;

        $user->magic_login = $hashed . '::' . $expire;
        $user->save();

        try {
            $this->login->sendMagicLoginEmail($user, $token);
        } catch (\Throwable $e) {
            // Email plugin handles its own logging.
        }

        $messages->add($language->translate('PLUGIN_LOGIN.MAGIC_LINK_SENT'), 'info');

        return true;
    }

    /**
     * Find all users matching email, across legacy and flex collections
     * (Login::getAccounts()).
     *
     * @return array<string,UserInterface> Keyed by username.
     */
    private function findUsersByEmail(string $email): array
    {
        $needle = mb_strtolower(trim($email));
        if ($needle === '') {
            return [];
        }

        $matches = [];
        foreach ($this->login->getAccounts() as $candidate) {
            $candidateEmail = mb_strtolower((string)$candidate->get('email'));
            if ($candidateEmail !== '' && $candidateEmail === $needle) {
                $matches[(string)$candidate->get('username')] = $candidate;
            }
        }

        return $matches;
    }

    /**
     * Pre-login ACL check for site.login.
     *
     * Flex users support authorize(..., 'test') which evaluates ACL without requiring authenticated=true.
     * Legacy users do not support that mode, so we fall back to direct user/group ACL lookup.
     */
    private function hasPreLoginSiteLoginAccess(UserInterface $user): bool
    {
        if ($user instanceof UserObject) {
            $authorized = $user->authorize('site.login', 'test');
            if (is_bool($authorized)) {
                return $authorized;
            }
        }

        return $this->hasLegacyPreLoginSiteAccess($user);
    }

    /**
     * Legacy pre-login ACL check for site.login using direct user access and configured groups.
     */
    private function hasLegacyPreLoginSiteAccess(UserInterface $user): bool
    {
        $userAccess = $this->normalizeAclBoolean($user->get('access.site.login'));
        if ($userAccess !== null) {
            return $userAccess;
        }

        $authorized = false;
        $groups = (array)$user->get('groups');
        $config = $this->grav['config'];

        foreach ($groups as $group) {
            if (!is_string($group) || $group === '') {
                continue;
            }

            $groupAccess = $this->normalizeAclBoolean($config->get("groups.{$group}.access.site.login"));
            if ($groupAccess === null) {
                continue;
            }

            $authorized = $groupAccess;
            if ($authorized === true) {
                break;
            }
        }

        return $authorized;
    }

    /**
     * Normalize Grav ACL values to bool/null preserving "unset" state.
     */
    private function normalizeAclBoolean($value): ?bool
    {
        if ($value === null || $value === '') {
            return null;
        }

        if (is_bool($value)) {
            return $value;
        }

        if (is_numeric($value)) {
            return (int)$value === 1;
        }

        return filter_var((string)$value, FILTER_VALIDATE_BOOLEAN, FILTER_NULL_ON_FAILURE);
    }

    /**
     * Handle the reset password action.
     *
     * @return bool True if the action was performed.
     * @throws \Exception
     */
    public function taskReset()
    {
        $data = $this->post;
        $language = $this->grav['language'];
        $messages = $this->grav['messages'];

        if (isset($data['password'])) {
            /** @var UserCollectionInterface $users */
            $users = $this->grav['accounts'];

            $username = $data['username'] ?? null;
            // A NUL byte gets the invalid link answer: PHP 8.6 file functions throw on one.
            $user = !empty($username) && strpos((string)$username, "\0") === false ? $users->find($username) : null;
            $password = $data['password'] ?? null;
            $token = $data['token'] ?? null;

            // The `pw_resets` limiter above only covers asking for a reset
            // email. Token submission is the endpoint an attacker would
            // actually hammer, so it gets its own counter, incremented on
            // failed attempts only (GHSA-x239-6jqx-5hjh).
            $rateLimiter = $this->login->getRateLimiter('token_attempts');
            $userKey = (string)($username ?? '');

            if ($rateLimiter->isRateLimited($userKey)) {
                $messages->add($language->translate('PLUGIN_LOGIN.RESET_INVALID_LINK'), 'error');
                $this->grav->redirectLangSafe($this->login->getRoute('forgot') ?? '/');

                return true;
            }

            if ($user && !empty($user->reset) && $user->exists()) {
                [$good_token, $expire] = explode('::', $user->reset);

                // Constant-time: a plain === leaks how many leading characters
                // of the token were right through its early exit.
                if (hash_equals($good_token, (string)$token)) {
                    if (time() > $expire) {
                        $messages->add($language->translate('PLUGIN_LOGIN.RESET_LINK_EXPIRED'), 'error');
                        $this->grav->redirectLangSafe($this->login->getRoute('forgot') ?? '/');

                        return true;
                    }

                    // The same rule every other new password follows. Checked once the link has
                    // proven good, and the link stays valid for another try.
                    try {
                        $this->login->validateField('password1', $password);
                    } catch (\RuntimeException $e) {
                        $messages->add($language->translate('PLUGIN_LOGIN.PASSWORD_VALIDATION_MESSAGE'), 'error');

                        $param_sep = $this->grav['config']->get('system.param_sep', ':');
                        $this->setRedirect(rtrim($this->login->getRoute('reset') ?? '', '/')
                            . "/task{$param_sep}login.reset/token{$param_sep}{$good_token}/user{$param_sep}{$user->username}");

                        return true;
                    }

                    unset($user->hashed_password, $user->reset);
                    $user->password = $password;
                    // Whoever knew the old password is signed out everywhere.
                    $this->login->endOtherSessions($user);
                    $user->save();

                    $messages->add($language->translate('PLUGIN_LOGIN.RESET_PASSWORD_RESET'), 'info');
                    $this->setRedirect($this->login->getRoute('login') ?? '/');

                    return true;
                }
            }

            $rateLimiter->registerRateLimitedAction($userKey);

            $messages->add($language->translate('PLUGIN_LOGIN.RESET_INVALID_LINK'), 'error');
            $this->grav->redirectLangSafe($this->login->getRoute('forgot') ?? '/');

            return true;

        }

        $user = $this->grav['uri']->param('user');
        $token = $this->grav['uri']->param('token');

        if (!$user || !$token) {
            $messages->add($language->translate('PLUGIN_LOGIN.RESET_INVALID_LINK'), 'error');
            $this->grav->redirectLangSafe($this->login->getRoute('forgot') ?? '/');

            return true;
        }

        return true;
    }

    /**
     * [login.regenerate2FASecret] A new 2FA secret and its QR code, for the
     * profile page's 2FA panel: "Enable 2FA", and "Regenerate" with 2FA on.
     * The secret is saved with 2FA off: it goes on only once a code from it
     * checks out (login.twofaEnable), so an account is never switched on with
     * a secret the person's app doesn't hold.
     *
     * @return bool
     */
    public function taskRegenerate2FASecret()
    {
        $this->twoFactorTask(function (UserInterface $user) {
            // Replacing an active second factor takes a current code, so a
            // signed-in session alone can't swap in a secret of its own (or,
            // since a new secret turns 2FA off, drop it). First-time setup
            // needs none.
            if ($this->login->hasActiveTwoFactor($user)) {
                $error = $this->login->twoFactorCodeError($user, $this->post['twofa_code'] ?? null);
                if ($error !== null) {
                    return ['status' => 'error', 'message' => $error];
                }
            }

            /** @var TwoFactorAuth $twoFa */
            $twoFa = $this->login->twoFactorAuth();
            $secret = $twoFa->createSecret();

            $this->login->saveTwoFactor($user, false, $secret);

            return [
                'status' => 'success',
                'image' => $twoFa->getQrImageData($user->username, $secret),
                'secret' => trim(chunk_split($secret, 4, ' ')),
            ];
        });

        return true;
    }

    /**
     * [login.twofaEnable] "Verify & Enable": turn 2FA on once a code from the
     * app checks out against the saved secret.
     *
     * @return bool
     */
    public function taskTwofaEnable()
    {
        $this->twoFactorTask(function (UserInterface $user) {
            $language = $this->grav['language'];

            if ($this->login->hasActiveTwoFactor($user)) {
                return ['status' => 'success', 'message' => $language->translate('PLUGIN_LOGIN.2FA_TURNED_ON')];
            }

            $secret = $this->login->storedTwoFactorSecret($user);
            $error = $secret === null
                ? $language->translate('PLUGIN_LOGIN.2FA_SECRET_NOT_SAVED')
                : $this->login->newTwoFactorCodeError($user, $secret, $this->post['twofa_code'] ?? null);
            if ($error !== null) {
                return ['status' => 'error', 'message' => $error];
            }

            $this->login->saveTwoFactor($user, true, $secret);

            return ['status' => 'success', 'message' => $language->translate('PLUGIN_LOGIN.2FA_TURNED_ON')];
        });

        return true;
    }

    /**
     * [login.twofaDisable] Turn 2FA off and drop the secret. Takes a current
     * code, so a signed-in session alone can't remove the second factor.
     *
     * @return bool
     */
    public function taskTwofaDisable()
    {
        $this->twoFactorTask(function (UserInterface $user) {
            if ($this->login->hasActiveTwoFactor($user)) {
                $error = $this->login->twoFactorCodeError($user, $this->post['twofa_code'] ?? null);
                if ($error !== null) {
                    return ['status' => 'error', 'message' => $error];
                }
            }

            $this->login->saveTwoFactor($user, false, '');

            return ['status' => 'success', 'message' => $this->grav['language']->translate('PLUGIN_LOGIN.2FA_TURNED_OFF')];
        });

        return true;
    }

    /**
     * Run one of the profile page's 2FA panel tasks for the signed-in account
     * and answer with JSON.
     *
     * Only a fully authorized session gets here. During the 2FA challenge the
     * session user is authenticated but not authorized, and gating on
     * `exists()` alone let a pending sign-in mint and read the account's new
     * secret (GHSA-7mgc).
     *
     * @param callable(UserInterface): array $action
     * @return never
     */
    private function twoFactorTask(callable $action): void
    {
        /** @var UserInterface $user */
        $user = $this->grav['user'];

        try {
            $response = $user->exists() && $user->authorized === true
                ? $action($user)
                : ['status' => 'error', 'message' => $this->grav['language']->translate('PLUGIN_LOGIN.ACCESS_DENIED')];
        } catch (\Exception $e) {
            $response = ['status' => 'error', 'message' => $e->getMessage()];
        }

        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        echo json_encode($response);
        exit;
    }

    /**
     * Mail the confirmation link for a waiting email change again, with a fresh
     * token so the link's day starts over.
     *
     * @return bool
     */
    public function taskResendEmailChange()
    {
        /** @var UserInterface $user */
        $user = $this->grav['user'];
        $language = $this->grav['language'];
        $messages = $this->grav['messages'];

        $this->setRedirect($this->login->getRoute('profile') ?: '/');

        if (!$user->exists() || $user->authorized !== true) {
            $messages->add($language->translate('PLUGIN_LOGIN.ACCESS_DENIED'), 'error');

            return false;
        }

        $this->login->refreshEmailFields($user);

        $pending = (string)$user->get('email_pending', '');
        if ($pending === '') {
            $messages->add($language->translate('PLUGIN_LOGIN.EMAIL_CHANGE_NOTHING_WAITING'), 'info');

            return false;
        }

        $limiter = $this->login->getRateLimiter('email_changes');
        if ($limiter->hasReachedLimit($user->username)) {
            $messages->add($language->translate(['PLUGIN_LOGIN.EMAIL_CHANGE_TOO_MANY', $limiter->getInterval()]), 'error');

            return false;
        }

        $limiter->registerRateLimitedAction($user->username);
        $this->login->requestEmailChange($user, $pending);
        $messages->add($language->translate(['PLUGIN_LOGIN.EMAIL_CHANGE_SENT', htmlspecialchars($pending, ENT_QUOTES, 'UTF-8')]), 'info');

        return true;
    }

    /**
     * Drop a waiting email change. The account keeps its current address.
     *
     * @return bool
     */
    public function taskCancelEmailChange()
    {
        /** @var UserInterface $user */
        $user = $this->grav['user'];
        $language = $this->grav['language'];
        $messages = $this->grav['messages'];

        $this->setRedirect($this->login->getRoute('profile') ?: '/');

        if (!$user->exists() || $user->authorized !== true) {
            $messages->add($language->translate('PLUGIN_LOGIN.ACCESS_DENIED'), 'error');

            return false;
        }

        $this->login->refreshEmailFields($user);

        if ((string)$user->get('email_pending', '') === '') {
            $messages->add($language->translate('PLUGIN_LOGIN.EMAIL_CHANGE_NOTHING_WAITING'), 'info');

            return false;
        }

        $this->login->clearEmailChange($user);
        $user->save();

        $messages->add($language->translate(['PLUGIN_LOGIN.EMAIL_CHANGE_CANCELLED', htmlspecialchars((string)$user->get('email', ''), ENT_QUOTES, 'UTF-8')]), 'info');

        return true;
    }

    /**
     * @return bool
     */
    public function taskInvite()
    {
        /** @var Forms $forms */
        $forms = $this->grav['forms'] ?? null;
        $form = $forms ? $forms->getActiveForm() : null;

        /** @var Language $t */
        $t = $this->grav['language'];

        if (null === $form) {
            $this->grav->fireEvent('onFormValidationError', new Event([
                'form' => $form,
                'message' => $t->translate("PLUGIN_LOGIN.INVALID_FORM"),
            ]));
            return false;
        }

        // An invitation decides what access a new account gets, so only a signed-in
        // user who manages accounts may send one. The form itself is not enough:
        // anyone who can load the page can submit it.
        if (!$this->login->isAuthenticated(['admin.super', 'api.super', 'admin.users', 'api.users.write'])) {
            $this->grav->fireEvent('onFormValidationError', new Event([
                'form' => $form,
                'message' => $t->translate('PLUGIN_LOGIN.ACCESS_DENIED'),
            ]));
            return false;
        }

        $data = $form->getData();
        $emails = $data['emails'] ?? null;
        $emails = array_unique(preg_split('/[\s,;]+/mu', $emails));
        $emails = array_filter($emails, static function ($str) { return $str && filter_var($str, FILTER_VALIDATE_EMAIL); });
        if (!$emails) {
            $this->grav->fireEvent('onFormValidationError', new Event([
                'form' => $form,
                'message' => $t->translate("PLUGIN_LOGIN.INVALID_INVITE_EMAILS"),
            ]));
            return false;
        }
        $message = $data['message'] ?? null;

        $defaults = [
            'expiration' => 86400
        ];
        $invite = (array)($form->getBlueprint()->get('form/meta/invite')) + $defaults;

        /** @var UserInterface $user */
        $user = $this->grav['user'];
        // Only a super user may invite someone into super access or into groups.
        if ($user->authorize('admin.super') !== true && $user->authorize('api.super') !== true) {
            $invite['account'] = static::stripSuperGrants((array)($invite['account'] ?? []));
        }
        $issuer = $user->email;
        $invitations = Invitations::getInstance();
        $list = [];
        foreach ($emails as $email) {
            $data = [
                'email' => $email,
                'created_by' => $issuer,
                'created_timestamp' => time(),
                'expiration_timestamp' => time() + $invite['expiration'],
                'account' => $invite['account']
            ];

            $invitation = new Invitation($invitations->generateToken(), $data);
            $old = $invitations->getByEmail($email);
            if ($old) {
                $invitations->remove($old);
            }
            $invitations->add($invitation);
            $list[] = $invitation;
        }

        $invitations->save();
        foreach ($list as $invitation) {
            $this->login->sendInviteEmail($invitation, $message, $user);
        }

        return true;
    }

    /**
     * Remove super access and group membership from an invitation's account settings.
     * Groups go too, because a group can carry any permission.
     *
     * @param array $account
     * @return array
     */
    public static function stripSuperGrants(array $account): array
    {
        unset($account['groups']);

        $access = $account['access'] ?? null;
        if (!is_array($access)) {
            unset($account['access']);

            return $account;
        }

        foreach (['admin', 'api'] as $scope) {
            // A scalar parent grant (`admin: true`) covers `super` as well.
            if (isset($access[$scope]) && !is_array($access[$scope])) {
                unset($access[$scope]);
            }
            unset($access[$scope]['super'], $access["{$scope}.super"]);
        }
        $account['access'] = $access;

        return $account;
    }

    /**
     * @return string
     */
    protected function getCurrentRedirect()
    {
        /** @var Uri $uri */
        $uri = $this->grav['uri'];
        $redirect = $uri->route();
        foreach ($uri->params(null, true) as $key => $value) {
            if (!in_array($key, ['task', 'nonce', 'login-nonce', 'logout-nonce'], true)) {
                $redirect .= $uri->params($key);
            }
        }

        return $redirect;
    }

    /**
     * Redirects an action
     */
    public function redirect()
    {
        if ($this->redirect) {
            $this->grav->redirectLangSafe($this->redirect, $this->redirectCode);
        }
    }

    /**
     * Set redirect.
     *
     * @param     $path
     * @param int $code
     */
    public function setRedirect($path, $code = 303)
    {
        $this->redirect = $path;
        $this->redirectCode = $code;
    }

    /**
     * @return array Array containing [redirect, code].
     */
    public function getRedirect()
    {
        return [$this->redirect, $this->redirectCode];
    }

    /**
     * Prepare and return POST data.
     *
     * @param array $post
     *
     * @return array
     */
    protected function &getPost(array $post)
    {
        unset($post[$this->prefix]);

        // Decode JSON encoded fields and merge them to data.
        if (isset($post['_json'])) {
            $post = array_merge_recursive($post, $this->jsonDecode($post['_json']));
            unset($post['_json']);
        }

        return $post;
    }

    /**
     * Recursively JSON decode data.
     *
     * @param  array $data
     *
     * @return array
     */
    protected function jsonDecode(array $data)
    {
        foreach ($data as &$value) {
            if (\is_array($value)) {
                $value = $this->jsonDecode($value);
            } else {
                $value = json_decode($value, true);
            }
        }

        return $data;
    }

    /**
     * Gets and sets the RememberMe class
     *
     * @param  mixed $var A rememberMe instance to set
     *
     * @return RememberMe\RememberMe Returns the current rememberMe instance
     * @deprecated 2.5.0 Use $grav['login']->rememberMe() instead
     */
    public function rememberMe($var = null)
    {
        return $this->login->rememberMe($var);
    }

    /**
     * Check if user may use password reset functionality.
     *
     * @param  UserInterface $user
     * @param $field
     * @param $count
     * @param $interval
     * @return bool
     * @deprecated 2.5.0 Use $grav['login']->getRateLimiter($context) instead. See Grav\Plugin\Login\RateLimiter class.
     */
    protected function isUserRateLimited(UserInterface $user, $field, $count, $interval)
    {
        return $this->login->isUserRateLimited($user, $field, $count, $interval);
    }

    /**
     * Reset the rate limit counter
     *
     * @param UserInterface $user
     * @param $field
     * @deprecated 2.5.0 Use $grav['login']->getRateLimiter($context) instead. See Grav\Plugin\Login\RateLimiter class.
     */
    protected function resetRateLimit(UserInterface $user, $field)
    {
        $this->login->resetRateLimit($user, $field);
    }


    /**
     * Authenticate user.
     *
     * @param  array $form Form fields.
     *
     * @return bool
     * @deprecated 2.6.2 Will be removed without replacement.
     */
    protected function authenticate($form)
    {
        // Remove login nonce.
        $form = array_diff_key($form, ['login-form-nonce' => true]);

        return $this->login->login($form, ['remember_me' => true])->authenticated;
    }
}
