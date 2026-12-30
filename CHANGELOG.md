# v3.13.14
## 12/30/2026

1. [](#bugfix)
    * Resetting a password on the site follows `system.pwd_regex`, like registration, the profile page and the API. A refused password returns to the reset form and the link stays valid. Thanks [@pecpec52-creator](https://github.com/pecpec52-creator)
    * The note about the originating site in Login's mails names `system.custom_base_url` when Site Host is empty

# v3.13.13
## 12/16/2026

1. [](#bugfix)
    * 2FA on your own account in the classic Admin works again. The 2FA panel is styled there and replaces the old "2FA Enabled" toggle, and saving an account in Admin keeps its 2FA as stored, so the form can no longer save 2FA as on without a secret (which never asked for a code) or turn it off without one. An account already saved as on without a secret is saved as off, and administrators can still turn someone else's 2FA off [#361](https://github.com/getgrav/grav-plugin-login/issues/361)
    * With regular (non-Flex) accounts, editing another user in the classic Admin no longer shows your own 2FA panel in place of their 2FA setting [#361](https://github.com/getgrav/grav-plugin-login/issues/361)
    * The 2FA panel's Enable, Verify & Enable, Regenerate and Disable save to the account as stored rather than your sign-in's copy of it, so they no longer undo changes made to your account in Admin since you signed in

# v3.13.12
## 12/07/2026

1. [](#improved)
    * Translations for all 13 languages are now complete, including Italian, which had none, and Hungarian, Croatian and Norwegian, which were mostly English. They come from translations.getgrav.org

# v3.13.11
## 12/03/2026

1. [](#new)
    * New **Account Menu Button** setting under Appearance: the logged-in account menu shows the account name (the default) or a user icon, in which case the name moves to the top of the menu. Thanks @ZapicoFormacion [#358](https://github.com/getgrav/grav-plugin-login/issues/358)

# v3.13.10
## 12/01/2026

1. [](#bugfix)
    * The logged-in account menu opens as a floating panel in any theme, instead of pushing the header taller in themes (or older Quark 2 versions) that don't style it. Thanks @ZapicoFormacion [#353](https://github.com/getgrav/grav-plugin-login/issues/353)

# v3.13.9
## 11/30/2026

1. [](#improved)
    * The logged-in status in a theme's header is a menu: the account name opens Profile and Logout links. It carries no styling of its own, so a theme styles it through the `login-status-*` classes (Quark 2 does), and a theme that overrides `partials/login-status.html.twig` keeps its own version. Thanks @ZapicoFormacion [#353](https://github.com/getgrav/grav-plugin-login/issues/353)
    * Spanish translations for the 2FA panel and its messages, and for the profile's password labels. Thanks @ZapicoFormacion [#357](https://github.com/getgrav/grav-plugin-login/issues/357)
1. [](#bugfix)
    * The 2FA QR code names the account after the site title (or host) and the username, such as `My Site:admin`, instead of showing every site as `Grav` with the title as the account. Authenticator apps already set up keep working. Thanks @ZapicoFormacion [#356](https://github.com/getgrav/grav-plugin-login/issues/356)
    * The profile, registration, password reset and login-by-link pages take their field labels from the plugin's translations instead of showing English field names such as "Fullname", and the profile no longer repeats "Passkeys" under its heading. Thanks @ZapicoFormacion [#354](https://github.com/getgrav/grav-plugin-login/issues/354)
    * The 2FA step of the login page no longer shows the field names `2fa_instructions` and `2fa_code` as labels, and the code field is labelled "Verification code". Thanks @ZapicoFormacion [#355](https://github.com/getgrav/grav-plugin-login/issues/355)

# v3.13.8
## 11/24/2026

1. [](#bugfix)
    * A login page request that posts `task` as a list instead of text no longer causes an error page
    * A dump of a login event, such as the debugger's, now holds only its status, username, message and redirect, never the submitted password, the account or the session
    * Error messages from login tasks are escaped before they are shown on the page
    * A remember-me cookie no longer signs in to an account that was deleted and created again under the same username
    * A profile save no longer writes back an older copy of the account's state, access, groups, password or passkeys, such as a passkey removed or access taken away since the session started

# v3.13.7
## 11/24/2026

1. [](#new)
    * The Admin2 trusted-host warning now has a button that sets Site Host to the address you're using in one click, saved to the environment you're working in, and a button that opens the Login settings
1. [](#bugfix)
    * [security] Only a Site Host or Custom Base URL with `https://` (or `http://`) counts as a trusted host. A value without a scheme left email links on the request host, while the admin warning was hidden and "Require Trusted Host" let the email through; it is now treated as not set

# v3.13.6
## 11/20/2026

1. [](#improved)
    * Added PHP 8.6 compatibility (while keeping PHP 7.3+ support): rejected NUL bytes in usernames before they reach account storage on login (`UserLoginEvent`, login by email), password reset (`Controller::taskReset()`), registration (`processUserRegistration()`, `Login::validateField()`), activation, email-change and magic-link URLs, and Admin2 user row actions, so PHP 8.6 filesystem `ValueError` exceptions give the usual failed-login, invalid-link or invalid-username answers instead of 500s; and added `Php86CompatibilityTest` with a check that the plugin source keeps to PHP 7.3 syntax
1. [](#bugfix)
    * Fixed a fatal parse error on PHP 7.3 (Grav 1.7) since 3.13.4: replaced the `??=` in the 2FA code check and the `match` in `SignOutController`

# v3.13.5
## 11/19/2026

1. [](#bugfix)
    * On Grav 2 the profile page's 2-Factor Authentication section showed even with **2FA Enabled** off. Its condition read `config.plugins.login.twofa_enabled`, which Grav 2's Twig sandbox keeps out of form conditions (plugin settings hold secrets), and a condition the sandbox refuses counts as true. The plugin now gives forms a `twofa_enabled` variable, as it does `passkeys_enabled`, and the profile form uses `condition: twofa_enabled`. A site with its own profile form should change its condition the same way

# v3.13.4
## 11/19/2026

1. [](#bugfix)
    * Turning on 2-Factor Authentication from the profile page now checks a code from your authenticator app before 2FA goes on. Before, nothing checked that the app and the account had the same secret: the first QR code shown was never saved, so anyone who scanned it, or scanned one and then pressed Regenerate, could end up with 2FA on and a secret their app didn't have, and be locked out at the next sign-in
1. [](#improved)
    * The profile page's 2-Factor Authentication section is now a panel that works the same way as Admin Next's: **Enable 2FA** shows the QR code and secret, **Verify & Enable** turns 2FA on once a code from the app checks out, and while it's on, **Regenerate** and **Disable** each ask for the current code. Each step happens on the spot (tasks `login.regenerate2FASecret`, `login.twofaEnable` and `login.twofaDisable`) and says what happened, so 2FA no longer rides on the profile form's Save button, and the Yes/No toggle and the separate "Current 2FA code" field are gone. A new secret, from Enable or Regenerate, leaves 2FA off until a code from it is verified. A site with its own profile form needs only its `2fa_secret` field: a `twofa_enabled` toggle still in the form is hidden and what it posts is ignored, and a `twofa_code` field draws nothing. The panel needs no jQuery
    * For other plugins: `Login::verifyNewTwoFactorCode()` and `newTwoFactorCodeError()` check a code against a secret being set up, `storedTwoFactorSecret()` reads the account's saved secret, and `Login::cleanTwoFactorSecret()` and `cleanTwoFactorCode()` tidy what was typed or posted. 2FA codes typed with a space, as apps show them ("123 456"), are now accepted

# v3.13.3
## 11/17/2026

1. [](#new)
    * **Remember every sign-in** (`rememberme.always`): keeps people signed in after every sign-in on the site, by password, passkey, magic link or a sign-in service, without a "Remember Me" checkbox, which the login form then hides. Useful for a sign-in form that has no checkbox, such as a store's. Admin sign-ins aren't affected. Off by default

# v3.13.2
## 11/16/2026

1. [](#bugfix)
    * A login no longer gets a "remember me" cookie while "Remember me" is off. Before, a request that asked for one, or a login through a plugin such as Login OAuth2, still got it, and the cookie worked once "Remember me" was turned on again
    * Signing in with a passkey with "Remember me" ticked now keeps you signed in, as signing in with a password does. The box was ignored, so a passkey sign-in was never remembered

# v3.13.1
## 11/09/2026

1. [](#bugfix)
    * Failed logins sent at the same moment are now all counted, and no more get through than `max_login_count` allows. Before, a burst of simultaneous wrong passwords could get past the limit and most of them were never recorded, so the account wasn't locked
    * Wrong 2FA codes and passkey requests sent at the same moment are limited the same way
1. [](#improved)
    * For other plugins: `RateLimiter::attempt()` checks the limit and records an attempt in one step, and `RateLimiter::synchronized()` runs code holding the limiter's lock

# v3.13.0
## 11/07/2026

1. [](#new)
    * **Sign out everywhere**: you can now sign a user out of all their browsers and Admin2 at once, including yourself to end your other sessions. Their account, password and API keys stay as they are. Find it in Admin2's Users list, in the plugin settings (for all users) or as `bin/plugin login sign-out`
    * For other plugins: `Login::signOutEverywhere()`, `signOutAccounts()`, `signOutEveryone()` and `getAccounts()`; `Login::sessionSignOutReason()` says why a session has to sign in again, and `Login::endOtherSessions()` takes the reason as its third argument
1. [](#bugfix)
    * A password change while "Remember me" is off now also deletes the account's "remember me" cookies, so turning it on again doesn't bring them back
    * A browser signed out for another reason than a password change (e.g. an email change, or its account disabled through the API) is no longer told that its password was changed
    * Changing your own password from a browser with a "remember me" cookie no longer brings back the other browsers' "remember me" cookies

# v3.12.1
## 11/03/2026

1. [](#new)
    * New **Show Password Form** setting (`show_password_form`) to hide the username and password form on the site login page, to offer only other login options such as single sign-on buttons. It only hides the form; password logins still work, and the "Sign in with a passkey" button stays
1. [](#improved)
    * The "Login by link" button shows only while the Email plugin can send the link
    * The plugin settings are grouped into sections by topic. Settings that moved:
        * **Redirect to login** and **Redirect after login**: Options → Routes › Login
        * **Redirect after logout**: Options → Routes › Logout
        * **Magic-link TTL**: Security › Magic Link → Options › Login Methods
        * **Max magic-link requests count** and **interval**: Security › Magic Link → Security › Rate Limits
        * **Failed passkey attempts** and **Failed passkey attempts window**: Security › Passkeys → Security › Rate Limits
        * **Max registration attempts count** and **interval**: User Registration → Security › Rate Limits
        * **Validate double entered password**: User Registration › Options → User Registration › Registration fields
        * **Set the user as disabled**, **Send activation email**, **Manually Enable** and **Login the user after registration**: User Registration › Options → User Registration › Account Activation
        * **Send notification email** and **Send welcome email**: User Registration › Options → User Registration › Emails

# v3.12.0
## 11/03/2026

1. [](#new)
    * Passkeys (Grav 2 only, off by default: `passkeys.enabled`). An account adds passkeys on its profile page and signs in with one, from 1Password, iCloud Keychain, Google Password Manager, Windows Hello or a security key, without its password. A passkey is both steps at once, so it skips the 2-Factor Authentication code, and at the 2FA step after a password it can stand in for the code. Passkeys are stored on the account, so the same passkey signs in to the site and to Admin2
    * The login form offers passkeys in the username field's autofill and as a "Sign in with a passkey" button, shown only in browsers that can use one (HTTPS)
    * Adding or removing a passkey asks for the current password (or, for an account without one, the current 2FA code), and `passkeys`/`webauthn_id` can't be set through the profile form
    * New settings: `passkeys.rp_id` and `passkeys.origin` for sites behind a proxy or sharing passkeys across subdomains, and per-IP limits for failed and started passkey ceremonies (`passkey_attempts`, `passkey_options`)
    * `Login::passkeys()` gives other plugins the passkey service, and the `onUserPasskeyAdded` / `onUserPasskeyRemoved` events fire on changes
1. [](#improved)
    * Ships lbuchs/webauthn for the passkey checks. It is only loaded on Grav 2 with PHP 8, so the plugin still installs and runs on Grav 1.7 and PHP 7.3

# v3.11.2
## 10/31/2026

1. [](#bugfix)
    * [security] The security fixes below were found by Anthropic's OSS Scanner
    * [security] The 2-Factor Authentication secret and QR code now show only on a member's own account
    * [security] Different spellings of one account name, such as capital letters or its email address, now share one sign-in attempt limit
    * [security] Email addresses containing template code are no longer accepted when registering, saving a profile or changing an email address
    * [security] Protected page media is now checked against the page that file is served from

# v3.11.1
## 10/29/2026

1. [](#improved)
    * [security] The profile page asks for your current password before a new email address, the same way it does before a new password, while an account with no password yet (one made by a sign-in service or a magic link) can still change its email without one. A site with its own profile form needs the `current_password` field for this, as it does for password changes
    * [security] Asking for a new email address now sends the old address a notice with the new one partly hidden (`an***@example.com`) and a link that cancels the change. The link works once, stops the confirm link working too, and signs the account out everywhere else, since "this wasn't me" means someone else may be signed in. Sent only when `profile.verify_email_change` is on
2. [](#bugfix)
    * [security] Confirming an email change now signs the account out of every other browser, API token and remember-me cookie, so a session someone else took over ends once the owner confirms. The browser that opened the link stays signed in when it's the owner's

# v3.11.0
## 10/23/2026

1. [](#improved)
    * The profile page asks for your current password before a new one, and for the new one twice, while an account with no password yet (one made by a sign-in service) can set its first without one
    * [security] Wrong current passwords on the profile page count toward the same lockout as failed sign-ins, so the form can't be used to guess a password
    * Changing or resetting your password signs your account out of every other browser, API token and remember-me cookie, and the browser you changed it in stays signed in
    * A site with its own profile form needs a `current_password` field (type `current_password`) for its members to keep changing their password, and gets the check on a repeated password by adding `password_confirm`
    * [security] Turning off 2-Factor Authentication on the profile page, or regenerating its secret while it is on, now takes the current code from your authenticator app, so a signed-in session alone can't remove or replace it
    * A site with its own profile form adds a `twofa_code` field (type `twofa_code`) to its 2-Factor Authentication section so members can still turn it off or regenerate it
2. [](#bugfix)
    * The profile page shows 2-Factor Authentication as it is stored after it was turned on or off in the admin or another browser, instead of writing the old setting back on the next save
    * [security] An account that has set up 2-Factor Authentication is now asked for its code at the site login, by a remember-me cookie and by a magic link even when the global 2-Factor Authentication setting is off, matching the Admin sign-in. The setting now only decides whether the profile page offers the setup
    * Turning 2-Factor Authentication on from the profile page without a saved secret now asks you to press Regenerate first, instead of saving an account that is never asked for a code
    * [security] An invitation link can only create one account, even when several registrations arrive at the same moment. Thanks @yssoe

# v3.10.1
## 10/16/2026

1. [](#bugfix)
    * Activation, password reset, email change, magic login and invitation links now include the sub-directory on multisite installs that use one, when `site_host` is not set [#241](https://github.com/getgrav/grav-plugin-login/issues/241)

# v3.10.0
## 10/14/2026

1. [](#new)
    * Changing your email on the profile page now sends a confirmation link to the new address, and the account only switches over once the link is opened. Until then the profile shows the waiting change, with buttons to send the link again or cancel it, and the old address gets a notice once the change goes through. On by default, with a new `profile.verify_email_change` setting to turn it off
    * Accounts now record the confirmed address in `email_verified` and `email_verified_at` when an email change or account activation link is opened (an activation link only counts for the address it was mailed to, so one that is opened after an administrator changed the email activates the account but leaves the new address unconfirmed), and `$grav['login']->isEmailVerified($user)` tells a plugin whether the current address is the confirmed one
    * New `onUserEmailChanged` event, fired with the account and the old and new address once an email change is confirmed
    * A signed-in browser keeps its own copy of the account, so a change confirmed in another browser used to be written back (the old address and the used link) by the next save from the old copy, such as regenerating the 2FA secret. The email fields of the session's copy are now refreshed from the stored account when a request starts, with either account storage
2. [](#bugfix)
    * The links in the account activation email and in the already registered notice (which points to the password reset page) are now full web addresses, so they work from the mail client, instead of a path like `/activate_user/...` unless `site_host` was set

# v3.9.14
## 10/13/2026

1. [](#bugfix)
    * Registering with an email address that the browser accepts but the server rejects, such as `test@test`, now shows the "Must be a valid email address" message instead of a 500 error. Thanks @wakqasahmed [#345](https://github.com/getgrav/grav-plugin-login/pull/345) [#302](https://github.com/getgrav/grav-plugin-login/issues/302)
    * The Spanish translation covers the newer settings, login link and lockout strings. Thanks @pmoreno-rodriguez [#346](https://github.com/getgrav/grav-plugin-login/pull/346)

# v3.9.13
## 10/06/2026

1. [](#bugfix)
    * An invitation form can now only be sent by a signed-in user who manages accounts, and only a super user can invite someone into super access or into groups

# v3.9.12
## 09/28/2026

1. [](#bugfix)
    * Retrying a login while locked out no longer extends the lockout, and the error now says how many minutes are actually left. Thanks @wakqasahmed [#343](https://github.com/getgrav/grav-plugin-login/pull/343) [#335](https://github.com/getgrav/grav-plugin-login/issues/335)

# v3.9.11
## 09/23/2026

1. [](#improved)
    * With Grav 2.2's lazy sessions turned on, visitors who are only reading pages no longer get a session cookie from the login plugin, so a proxy or CDN can cache those pages.
    * With lazy sessions turned on, a visitor who opens the login page is still sent back to the page they came from once they have logged in.

# v3.9.10
## 09/22/2026

1. [](#new)
    * The German translation now covers the rest of the plugin's messages. Thanks @Tanzzwerg [#342](https://github.com/getgrav/grav-plugin-login/pull/342)

1. [](#improved)
    * The fields on the registration, profile, forgot-password and magic-link pages carry an id, so clicking a field's label puts the cursor in it and screen readers announce the two together. Thanks @Tanzzwerg [#342](https://github.com/getgrav/grav-plugin-login/pull/342)

1. [](#bugfix)
    * The two-factor setup on the profile page works on themes that write their scripts into the page head. The jQuery library it needs was registered too late to reach those pages, so the button that generates a new secret did nothing. Thanks @onetrev [grav-plugin-form#656](https://github.com/getgrav/grav-plugin-form/issues/656)

# v3.9.9
## 09/17/2026

1. [](#bugfix)
    * **[security] Someone who has entered a correct password but not yet answered the two-factor prompt can no longer change the account's profile.** The profile form only checked that a user was in the session, not that they had finished logging in, so the second factor could be sidestepped by editing the account it protects. Thanks to @redwolf1919
    * **[security] "Remember me" no longer skips the two-factor prompt.** The cookie was written as soon as the password was accepted, and returning with it logged you straight in. It is now written only after the second factor succeeds, and restoring a session from it asks for the code again. Devices remembered before this release will ask for a code on their next visit. Thanks to @redwolf1919
    * **[security] The password reset page is now always the one this plugin ships.** A reset link carries a credential in its URL, and a page authored in the site's own content could be placed on that route and read it. Any custom body on the reset page is no longer rendered. Thanks to @redwolf1919

# v3.9.8
## 09/13/2026

1. [](#bugfix)
    * Clearing an optional field on the frontend profile form now actually clears it, instead of silently keeping the previous value. Thanks @sridharkalaibala [#340](https://github.com/getgrav/grav-plugin-login/pull/340)
    * A profile form that fails validation now says so, rather than reporting the profile as updated while discarding the changes

# v3.9.7
## 09/09/2026

1. [](#improved)
    * **Content hidden behind the `authenticated()` Twig function or the `[authenticated]` shortcode is no longer shown to someone who has entered a correct password but has not yet answered the two-factor prompt.** Thanks to @geoffrey-diederichs and @AlpetGexha
    * **Logging out now requires the request to have come from your own site**, so another site can no longer sign your visitors out by linking to it. This also stopped a forged link from clearing a person's "remember me" login on their other devices. Thanks to @manus-use

1. [](#new)
    * The titles and headings on the login, forgot, reset, register, profile and unauthorized pages now come from translation keys, so they follow the visitor's language instead of always showing English. Thanks to @NoNoNo [#300](https://github.com/getgrav/grav-plugin-login/issues/300)
1. [](#bugfix)
    * Media stored in a modular subfolder of a login-protected page is no longer served to visitors who are not logged in. Thanks to @clesmian [#294](https://github.com/getgrav/grav-plugin-login/issues/294)
    * The password reset page no longer jumps from a first-level to a third-level heading
1. [](#improved)
    * The description of the "Protect a login-protected page media" setting now explains that it covers media requested through the page route, and cannot cover a request made straight to the file's own path. Thanks to @complanar [#45](https://github.com/getgrav/grav-plugin-login/issues/45)

# v3.9.6
## 09/03/2026

1. [](#improved)
    * An account file with no `state` set is treated as enabled when a login is refused, matching how Grav itself reads it, so the refusal message is right either way

# v3.9.5
## 09/02/2026

1. [](#improved)
    * The German login screens no longer show English for the profile-updated message, the email and password field labels, and the two Submit buttons. Thanks to @nerdyjan [#338](https://github.com/getgrav/grav-plugin-login/issues/338)
1. [](#bugfix)
    * A stray quotation mark no longer appears after the German label for protecting media on login-protected pages.

# v3.9.4
## 08/24/2026

1. [](#new)
    * Added German and French translations for the magic-link login screens, emails and settings. Thanks to @nerdyjan for contributing the German and French wording [#337](https://github.com/getgrav/grav-plugin-login/issues/337)
1. [](#bugfix)
    * The German and French "password reset sent" message no longer confirms whether an account exists for the address entered, matching the English wording

# v3.9.3
## 08/21/2026

1. [](#bugfix)
    * [security] The two-factor step now limits how many wrong codes may be submitted for an account, with its own counter that a fresh password login does not reset, so a six-digit code can no longer be guessed without limit by someone who already has the password ([GHSA-9j6w-2q6c-q3q8](https://github.com/getgrav/grav-plugin-login/security/advisories/GHSA-9j6w-2q6c-q3q8)).
    * [security] Administrators who hold super access only through a group are now recognised as super when guarding account actions, so a lower-privileged user manager can no longer act on them ([GHSA-vv8m-jqpm-38x4](https://github.com/getgrav/grav-plugin-login/security/advisories/GHSA-vv8m-jqpm-38x4)).

# v3.9.2
## 08/07/2026

1. [](#bugfix)
    * [security] Invitation emails now honour the Site Host setting like the other login emails do, so an invitation link can no longer be pointed at a spoofed host by the address the request arrived on ([GHSA-69vf-mjxw-x79j](https://github.com/getgrav/grav/security/advisories/GHSA-69vf-mjxw-x79j)).
    * [security] With Require Trusted Host enabled, activation, magic login and invitation emails are now held back as well, where previously only password reset emails were ([GHSA-69vf-mjxw-x79j](https://github.com/getgrav/grav/security/advisories/GHSA-69vf-mjxw-x79j)).
    * [security] An account that can manage users but is not a super admin can no longer clear a super admin's login lockout from the Users list ([GHSA-985r-mpj8-5rqw](https://github.com/getgrav/grav/security/advisories/GHSA-985r-mpj8-5rqw)).
    * The Site Host and Require Trusted Host settings now describe every kind of email they affect, rather than naming only password reset and activation.

# v3.9.1
## 08/05/2026

1. [](#bugfix)
    * [security] Password reset and account activation links are now checked with a routine that takes the same amount of time whichever characters differ, so the check can no longer hint at how much of a guess was right ([GHSA-x239-6jqx-5hjh](https://github.com/getgrav/grav/security/advisories/GHSA-x239-6jqx-5hjh)).
    * [security] Repeatedly submitting a wrong password reset or activation link for the same account is now refused after a handful of tries, configurable under the plugin's security settings.
    * [security] When registration finishes over email, submitting an address that already has an account now gives the same answer as any other address, and a notice goes to the account holder instead, so the form no longer confirms who is registered ([GHSA-crh8-xm27-j9g9](https://github.com/getgrav/grav/security/advisories/GHSA-crh8-xm27-j9g9)).
    * [security] Registration attempts from one address are now capped over a time window, configurable under the plugin's user registration settings.

# v3.9.0
## 07/30/2026

1. [](#new)
    * Added a `bin/plugin login unlock-user` command to clear the temporary lockout applied after too many failed logins, by username, by IP address, or all at once.
    * The Admin Next users list now shows which accounts are locked out, with a button to clear the lockout.

# v3.8.13
## 07/14/2026

1. [](#bugfix)
    * [security] Remember Me login tokens now actually expire after the configured timeout, closing a gap where a captured cookie stayed valid indefinitely instead of the default 7 days (GHSA-mj78-8gwc-vxjj). Thanks to chakrapani150 for the report.

# v3.8.12
## 07/08/2026

1. [](#bugfix)
    * [security] The profile self-update form now ignores client-supplied `groups` and `access` fields, closing a privilege-escalation gap where a logged-in user could grant themselves super-admin if an administrator had added those fields to the registration allowlist (GHSA-h33v-82r9-v8pm). Thanks to zx (Jace) for the report.

# v3.8.11
## 06/29/2026

1. [](#bugfix)
    * [security] Regenerating a user's two-factor secret now requires a fully authorized session, closing a window where someone who had the victim's password could rotate the secret and bypass the second factor (GHSA-7mgc-c7pq-3rr3).
    * [security] Regenerating a two-factor secret now requires a POST request with a valid form nonce, preventing an off-site page from silently resetting a logged-in user's secret (GHSA-4px8-7p53-282r).

# v3.8.10
## 06/22/2026

1. [](#improved)
    * The `form_button_classes` and `form_button_outer_classes` theme variables now apply to the forgot, reset, magic-link and logout buttons too, so a theme can restyle every login button by setting them once instead of overriding each template. Thanks to @3e33 for the report.

# v3.8.9
## 06/19/2026

1. [](#improved)
    * Simplified the admin warning shown when email links are not pinned to a trusted host, and linked it to a new documentation page that explains the issue and how to fix it.

# v3.8.8
## 06/17/2026

1. [](#bugfix)
    * The new `authenticated()` Twig function no longer uses syntax that only works on PHP 8.1 and newer, so the plugin loads again on Grav 1.7 sites running older PHP instead of failing with a parse error.

# v3.8.7
## 06/17/2026

1. [](#new)
    * Added an `authenticated()` Twig function that lets page content check whether the current visitor is logged in, optionally requiring a given permission or group, working inside the Grav 2 content sandbox where the `grav.user` object is blocked.
    * Added optional `[authenticated]` and `[guest]` shortcodes that run the same login, permission and group checks for sites that use shortcodes instead of Twig in content.
2. [](#improved)
    * The password reset page now shows the username through a `[uri param="user" /]` shortcode instead of Twig in content, so it works out of the box on Grav 2 where Twig in content is disabled by default (adds a shortcode-core dependency).

# v3.8.6
## 06/16/2026

1. [](#new)
    * Added a "Require Trusted Host" security option that refuses to send password reset emails unless a Site Host (or the core Custom Base URL) is configured, instead of falling back to the request host.
2. [](#improved)
    * [security] The admin now shows a warning banner (in both the classic admin and Admin 2.0), and a line is written to the log, whenever password reset, activation, or magic-login email links are being built from the request host because neither the Site Host nor the core Custom Base URL is set, since a spoofed host could otherwise redirect those links to an attacker. Thanks to @n00o00b for the report.

# v3.8.5
## 06/08/2026

1. [](#bugfix)
    * [security] The login form no longer follows an off-site `_redirect` target, closing an open redirect that an unauthenticated request could trigger through the `twofa_cancel` task (CWE-601). Thanks to @iliaal for the report.

# v3.8.4
## 05/13/2026

1. [](#improved)
    * Vendor updates

# v3.8.3
## 04/24/2026

1. [](#new)
   * `bin/plugin login new-user` now supports picking which admin permission type(s) to grant when Admin Access is chosen: **classic Admin** (`admin.*`), **Admin2** (`api.*`), or **both**. Interactive mode adds a follow-up question with the detected default pre-selected (based on which admin plugin is installed under `user/plugins/`); scripted mode accepts a new `--admin-type admin|api|both` option and falls back to the same auto-detection when omitted.
1. [](#bugfix)
   * CLI-created admin users can now log into Admin2 on Grav 2.0. Previously only `admin.super` was written, which Admin2 ignores — see [#329](https://github.com/getgrav/grav-plugin-login/issues/329).

# v3.8.2
## 04/24/2026

1. [](#bugfix)
   * [security] Fixed unauthenticated privilege escalation in `Login::register` (GHSA-pxm6-mhxr-q4mj): if an admin added `groups` or `access` to `user_registration.fields`, an attacker could self-register as super-admin by POSTing those values. Registration form input for those fields is now ignored with a log warning; server-side config, `default_values`, and invitations remain authoritative.
2. [](#improved)
   * IP pseudonymization (rate-limit keys, remember-me cookie salt) now uses `Security::getNonceKey()` when running on Grav 2.0+, and continues to read `security.salt` from config on Grav 1.7. Tracks Grav 2.0's GHSA-3f29-pqwf-v4j4 remediation (HMAC key is no longer reachable via sandboxed Twig).

# v3.8.1
## 04/17/2026

1. [](#new)
   * **Magic Link (passwordless) login** — new `taskMagicRequest` endpoint sends a one-time, TTL-bound login link by email. Crypto-random token, SHA-256 hash stored server-side, invalidated before login, rate-limited per IP and per user. Neutral response regardless of account state to avoid enumeration. Opt-in via `magic_link.enabled` in `login.yaml` (off by default); adds a "Login by link" button on the login form when enabled. ([#326](https://github.com/getgrav/grav-plugin-login/pull/326), [#328](https://github.com/getgrav/grav-plugin-login/pull/328))
   * Login / activation / reset / welcome / notification / invite emails are now sent as **multipart `text/html + text/plain`**, so mail clients that strip HTML still render a readable body. Shared `text` macro converts HTML → plain text while preserving paragraphs and lists. ([#325](https://github.com/getgrav/grav-plugin-login/pull/325))
2. [](#improved)
   * Migrated legacy CSS to CSS3 ([#312](https://github.com/getgrav/grav-plugin-login/pull/312))
   * Switched hard-coded `http://` doc/support links to `https://` ([#313](https://github.com/getgrav/grav-plugin-login/pull/313))
   * Improved Spanish translation ([#319](https://github.com/getgrav/grav-plugin-login/pull/319))
   * Pruned unused i18n strings ([#301](https://github.com/getgrav/grav-plugin-login/pull/301))
   * Documented the invite flow in the README
3. [](#bugfix)
   * Resending a now-invalid invite no longer returns a 500 — surfaces a clean error instead. ([#322](https://github.com/getgrav/grav-plugin-login/pull/322))

# v3.8.0
## 08/25/2025

1. [](#new)
   * PHP 8.4 compatibility
1. [](#improved)
   * Updated vendor libraries to latest
   * Updated Support links

# v3.7.9
## 05/15/2024

1. [](#improved)
   * Added default `site_host:` entry to `login.yaml` configuration file

# v3.7.8.1
## 04/19/2024

1. [](#bugfix)
    * Fixed a typo in `Email::sendActivationEmail()` [#303](https://github.com/getgrav/grav-plugin-login/issues/303)

# v3.7.8
## 04/16/2024

1. [](#improved)
   * Use `random_bytes()` for password reset and activation, only fallback to `mt_rand()` if there's a generation error - discovered by [Fortbridge](https://fortbridge.co.uk)
   * Added a new `site_host` field in the "Security" section to use in password reset and activation links sent in email. This allows you to avoid any "Password Reset Poisoning" attacks. - discovered by [Fortbridge](https://fortbridge.co.uk)
   * Added a new warning in reset and activation emails that shows the "site host" clearly in order to avoid any nefariously sent emails.

# v3.7.7
## 01/05/2024

1. [](#improved)
   * Updated French translation [#292](https://github.com/getgrav/grav-plugin-login/pull/292)
   * Updated Russian translation [#295](https://github.com/getgrav/grav-plugin-login/pull/295)
   * Prevent session fixation only if initialized [#296](https://github.com/getgrav/grav-plugin-login/pull/296)

# v3.7.6
## 06/29/2023

1. [](#bugfix)
   * Don't save an empty user file on password reset of non-existing user

# v3.7.5
## 06/14/2023

1. [](#bugfix)
   * Sanitized `email` during the "forgot password" process to protect against XSS attacks
   * Fixed an account enumeration vulnerability in forgot password [#293](https://github.com/getgrav/grav-plugin-login/pull/293)

# v3.7.4
## 05/09/2023

1. [](#improved)
   * Removed `FILTER_SANITIZE_STRING` input filter in favor of `htmlspecialchars(strip_tags())`
   * Require Grav `v1.7.41` for new  `UserGroupObject::groupNames` to address deprecation message
   * Updated to BaconQRCode `v2.0.8`

# v3.7.3
## 02/17/2023

1. [](#bugfix)
   * Fixed an issue where user was not being redirected to the correct page after login

# v3.7.2
## 01/02/2023

1. [](#new)
   * Added new `onBeforeSessionStart()` event to store redirect + messages when session is regenerated during login
   * Requires Grav `1.7.38` for new event availability

# v3.7.1
## 06/14/2022

1. [](#bugfix)
    * PHP 8.1 fixes in QR code library

# v3.7.0
## 03/28/2022

1. [](#new)
    * Require **Grav 1.7.32**, **Form 6.0.0** and **Email 3.1.6**
    * Added support for fully customizable email templates
    * Added `Grav\PluginsLogin\Email` class to simplify sending emails
    * Added `PageAuthorizeEvent` event for customizing page access
1. [](#bugfix)
    * Removed ACL checks for page modules as they caused unexpected behavior

# v3.6.3
## 03/14/2022

1. [](#improved)
    * Improved multi-site support in user emails

# v3.6.2
## 01/12/2022

1. [](#new)
   * Support for `YubiKey OTP` 2-Factor authenticator
   * Requires Grav `v1.7.27`

# v3.6.1
## 01/03/2022

1. [](#bugfix)
   * Fixed issue with forgot password error message translation [#285](https://github.com/getgrav/grav-plugin-login/pull/285)

# v3.6.0
## 10/26/2021

1. [](#new)
    * Create a new "invite users" feature
    * Add CLI option for language [#277](https://github.com/getgrav/grav-plugin-login/issues/277)

# v3.5.3
## 09/29/2021

1. [](#bugfix)
    * Fixed double language in redirection after successful login [grav#3411](https://github.com/getgrav/grav/issues/3411)

# v3.5.2
## 09/14/2021

1. [](#new)
    * Require **Grav 1.7.21**
    * Added support for `{% throw 401 'Unauthorized' %}` and `{% throw 403 'Forbidden' %}` from twig template to show appropriate login pages
1. [](#improved)
    * Unauthorized page uses now `HTTP 403` code
    * Remove notification on unauthorized page
1. [](#bugfix)
    * Fixed broken CLI [#280](https://github.com/getgrav/grav-plugin-login/issues/280)
    * Remove dynamic defaults in `route_after_login` and `route_after_login` settings as they have no effect

# v3.5.1
## 08/31/2021

1. [](#bugfix)
   * Fixed white-page during new install with admin

# v3.5.0
## 08/31/2021

1. [](#new)
   * Require **Grav 1.7.19**, **Form 5.1.0** and **Email 3.1.0**
   * Added support for adding login pages by `$grav['login']->addPage()`
   * Added support for getting all login routes by `$grav['login']->getRoute()`
   * Added support for form layouts
   * Deprecated methods `LoginPlugin::defaultRedirectAfterLogin()` and `LoginPlugin::defaultRedirectAfterLogout()`
1. [](#improved)
   * Speed up `visibility_requires_access` checks by restricting full check to only visible pages
1. [](#bugfix)
   * Fixed login pages with redirect breaking the site

# v3.4.4
## 06/16/2021

1. [](#new)
   * Updated 2FA library
1. [](#bugfix)
   * Fixed missing email conflict check when calling `Login::register()`

# v3.4.3
## 05/19/2021

1. [](#bugfix)
    * Fixed failing Flex User validation if user has changed in the filesystem (requires Grav 1.7.13) [#278](https://github.com/getgrav/grav-plugin-login/issues/278)

# v3.4.2
## 04/06/2021

1. [](#improved)
   * `Login::register()` now validates all the provided built-in user fields, not just username
   * Improved user field validation
   * Do not validate optional `fullname` field, it's already handled in the registration form

# v3.4.1
## 02/17/2021

1. [](#new)
  * Added Lithuanian translation [#270](https://github.com/getgrav/grav-plugin-login/pull/270)
  * Added Chinese Translation [#245](https://github.com/getgrav/grav-plugin-login/pull/345)
  * Added Brazillian Portuguese [#222](https://github.com/getgrav/grav-plugin-login/pull/222)

# v3.4.0
## 01/31/2021

1. [](#new)
   * Prevent information leak on every ACL protected page by always setting Cache-Control [#264](https://github.com/getgrav/grav-plugin-login/issues/264))
1. [](#improved)
   * Allow browser caching for all login/profile pages
   * Composer update

# v3.3.8
## 12/11/2020

1. [](#bugfix)
   * Fixed saving another user in Admin with 2FA enabled regenerating 2FA secret [#268](https://github.com/getgrav/grav-plugin-login/issues/268)

# v3.3.7
## 12/02/2020

1. [](#bugfix)
    * Flex Users: Make sure the user object is fresh and not cached

# v3.3.6
## 09/24/2020

1. [](#bugfix)
    * Fixed typos causing invalid config for logout
    * Fixed cache issues with user login pages [#264](https://github.com/getgrav/grav-plugin-login/issues/264)

# v3.3.5
## 06/10/2020

1. [](#bugfix)
    * Fixed broken lang strings [#258](https://github.com/getgrav/grav-plugin-login/pull/258)

# v3.3.4
## 06/08/2020

1. [](#improved)
    * Missing language strings [#254](https://github.com/getgrav/grav-plugin-login/pull/254)

# v3.3.3
## 06/05/2020

1. [](#bugfix)
    * Fixed saving in 'normal' mode with `visibility_requires_access` [#228](https://github.com/getgrav/grav-plugin-login/issues/228)
    * Fixed missing `|raw` on content in profile template
    * Fixed blueprint

# v3.3.2
## 06/03/2020

1. [](#new)
    * Grav 1.7 only: Added `Sync User in Session` feature [#252](https://github.com/getgrav/grav-plugin-login/issues/252)
1. [](#improved)
    * Refactored code to use helper methods to find redirect routes
    * Added error message when user cannot log in because of account has not been activated or it has been disabled
    * Set better defaults for redirects on login and logout
    * Fixed proper highlights and default states for admin option toggles

# v3.3.1
## 05/07/2020

1. [](#bugfix)
    * Set missing default logout route to `/` for homepage

# v3.3.0
## 04/30/2020

1. [](#new)
    * Rate limiter logic was moved to login events and can be turned on with `['rate_limit' => true]` option
    * Rate limiter sets `UserLoginEvent::AUTHENTICATION_CANCELLED` and triggers `onUserLoginFailure` event
    * Login now triggers extra `onUserLoginAuthorized` event if user is authorized
    * 2FA now triggers either `onUserLoginAuthorized` or `onUserLoginFailure` event with `AUTHORIZATION_CHALLENGE` state
1. [](#bugfix)
    * Fixed issue with backwards compatibility for `route_after_login` and `route_after_logout`
    * Removed duplicate entries in `blueprint.yaml` causing YAML errors
    * Fixed logout not removing task if there was no redirect set
    * Fixed remember me triggering `onUserLoginFailure`, use `onUserLoginGuest` event instead

# v3.2.0
## 04/27/2020

1. [](#new)
    * CHANGE: `redirect_to_login` and `redirect_after_logout` are now boolean, with accompanying `route_after_login` and `route_after_logout` options.  NOTE: Compatibility is maintained with existing config.
1. [](#improved)
    * Improved configuration layout
    * Better handling of login route when that page doesn't exist
1. [](#bugfix)
    * Fixed guest only pages requiring login
    * Fixed issue when logging out, not redirecting, and attempting to log right back in

# v3.1.0
## 03/05/2020

1. [](#new)
    * Added new `onUserActivated` event [#242](https://github.com/getgrav/grav-plugin-login/issues/242)
    * Change session ID during login to prevent session fixation (requires Grav 1.7)
1. [](#bugfix)
    * Turn off extra debug messages [#244](https://github.com/getgrav/grav-plugin-login/issues/244)
    * Fixed `groups` field not listing available user groups

# v3.0.6
## 02/11/2020

1. [](#new)
    * Pass phpstan level 1 tests
    * Updated 2FA library to v1.7.0
1. [](#improved)
    * Added some debugging messages (turned off by default)

# v3.0.5
## 01/02/2020

1. [](#bugfix)
    * Fixed bug in `Login::isUserAuthorizedForPage()` where rules is a list of permissions
    * Fixed password reset link [#233](https://github.com/getgrav/grav-plugin-login/pull/233)
    * Fixed Typo [#236](https://github.com/getgrav/grav-plugin-login/pull/236)

# v3.0.4
## 10/03/2019

1. [](#bugfix)
    * Fixed bad redirect after login on multi-language site [#217](https://github.com/getgrav/grav-plugin-login/issues/217)
    * Fixed basic login not obeying `redirect_after_login` option
    * Provide default `redirect_after_activation` option [#225](https://github.com/getgrav/grav-plugin-login/issues/225)

# v3.0.3
## 07/01/2019

1. [](#bugfix)
  * Fix for not redirecting to secure page after login [#199](https://github.com/getgrav/grav-plugin-login/issues/199)
  * Fixed `bin/plugin login new-user` ACL when using Flex Users

# v3.0.2
## 05/09/2019

1. [](#new)
  * Added `ru` and `uk` translations [#208](https://github.com/getgrav/grav-plugin-login/pull/208)
1. [](#improved)
  * Fixed typo in README.md
  * Added support for IPv6 addresses for login rate limiting @Vivalldi [#204](https://github.com/getgrav/grav-plugin-login/issues/204)

# v3.0.1
## 04/17/2019

1. [](#improved)
    * Extra checks for page visibility [#166](https://github.com/getgrav/grav-plugin-login/issues/166)

# v3.0.0
## 04/11/2019

1. [](#new)
    * Added **2-Factor Authentication** support for front-end (2FA)
    * New CLI command to `lookup` users
    * Check requirements to use new `lookup` command
    * Added support for the new `Flex User` object
1. [](#improved)
    * Use `$grav['accounts']` instead of `$grav['users']`
    * Update all Login classes to rely on `PageInterface` instead of `Page` class
    * Updated typehints from `User` to `UserInterface`
    * Use `$grav['users']` collection instead of deprecated static calls
    * Invalidate cache when modifying users from CLI
    * Updated code to PHP 7.1 features
1. [](#bugfix)
    * Fix login on registration (FlexUsers)

# v2.8.4
## 03/20/2019

1. [](#improved)
  * Enable "brute force" protection by default [#195](https://github.com/getgrav/grav-plugin-login/pull/195)
  * UPdated various language translations
1. [](#bugfix)
  * Set security timeouts in blueprints to use `minutes` rather than `seconds` [#194](https://github.com/getgrav/grav-plugin-login/issues/194)
  * Send "notification" email to `to` address rather than `from` [#188](https://github.com/getgrav/grav-plugin-login/pull/188)

# v2.8.3
## 01/25/2019

1. [](#new)
  * Wrap data in `onUserLoginRegisterData` event in object to allow reference
1. [](#improved)
  * IP pseudonymization for rate limiter [#196](https://github.com/getgrav/grav-plugin-login/pull/196)
  * Made some error lang strings more generic to relfect ability to change username/password requirements
1. [](#bugfix)
  * Fix redirectLangSafe in login controller [#192](https://github.com/getgrav/grav-plugin-login/pull/192)

# v2.8.2
## 12/14/2018

1. [](#new)
  * Fire `onUserLoginRegisteredUser()` event to allow manipulation of User object after registration

# v2.8.1
## 12/13/2018

1. [](#bugfix)
  * Fix various redirects to use `lang-safe` variety for better multi-language support [#186]((https://github.com/getgrav/grav-plugin-login/issues/186))
  * Ensure only defined `user_registration.fields` are allowed in registration and profile forms

# v2.8.0
## 11/12/2018

1. [](#new)
    * Store remember me triplets into `user://data/rememberme` instead of storing them into the cache
    * Ability to register + authorize but require accounts to be manually enabled [#180](https://github.com/getgrav/grav-plugin-login/issues/180)
1. [](#improved)
    * If login on registration or activation has been turned on, use login redirect if override is not set
    * Don’t set default templates for `register` and `unauthorized`, use overridable templates [#179](https://github.com/getgrav/grav-plugin-login/issues/179)
    * Updated `de.yaml` [#175](https://github.com/getgrav/grav-plugin-login/pull/175)
    * Updated `ru.yaml` [#176](https://github.com/getgrav/grav-plugin-login/pull/176)
1. [](#bugfix)
    * Fixed broken remember me functionality
    * Fixed client side validation in login forms
    * Fix uppercase and Unicode username handling [#177](https://github.com/getgrav/grav-plugin-login/pull/177)

# v2.7.3
## 06/20/2018

1. [](#bugfix)
    * Fixed regression with `redirect_after_login` setting [#164](https://github.com/getgrav/grav-plugin-login/issues/164)

# v2.7.2
## 06/11/2018

1. [](#new)
    * Norwegian translation added [#163](https://github.com/getgrav/grav-plugin-login/issues/163)
1. [](#bugfix)
    * Fixed issue with `redirect_after_login` being ignored [#164](https://github.com/getgrav/grav-plugin-login/issues/164)
    * CLI commands `change-user-state` and `change-password` were ignoring desired username [#161](https://github.com/getgrav/grav-plugin-login/issues/161)

# v2.7.1
## 06/03/2018

1. [](#bugfix)
    * Removed extra unnecessary username check [#159](https://github.com/getgrav/grav-plugin-login/issues/159)
    * CLI command `add-user` ignores desired username [#157](https://github.com/getgrav/grav-plugin-login/issues/157)

# v2.7.0
## 05/11/2018

1. [](#new)
    * Moved support for 2FA authentication into Login plugin (only supported in Admin currently)
    * Updated plugin dependencies (Grav >= 1.4.5, Form >=2.13.4, Email >=2.7.0)
1. [](#improved)
    * Added cleaner way for 3rd party providers to add twig templates to login form
    * Use `Login` class validation methods in CLI
    * Added logging of login exceptions
    * Show denied message only when authenticated but not authorized
1. [](#bugfix)
    * Don't allow Profile saving if a Grav user account doesn't exist (OAuth/LDAP users for example)
    * Don't allow PW reset if no current password exists (OAuth/LDAP users for example)

# v2.6.3
## 04/12/2018

1. [](#bugfix)
    * Fixed issue with saving profile and stating email has already exists

# v2.6.2
## 04/12/2018

1. [](#new)
    * Added custom logout redirect configuration option
    * Added support for `Login::login()` and `Login::logout()` to return `UserLoginEvent` instance instead of `User`
    * Added support for custom login messages and redirects set in `UserLoginEvent`
1. [](#bugfix)
    * Fixed typo in activation email body [#151](https://github.com/getgrav/grav-plugin-login/issues/151)

# v2.6.1
## 03/19/2018

1. [](#improved)
    * Fixed undefined index if login form didn't contain username/password

# v2.6.0
## 02/22/2018

1. [](#improved)
    * Disabled user registration by default. Enable it manually if you need it.
    * Disabled user-login-on-registration by default. Enable it manually if you need it.
    * Check for existing email addresses when updating User profile.

# v2.5.0
## 12/05/2017

1. [](#new)
    * Added `$grav['login']->login()` and `$grav['login']->logout()` functions with event hooks
    * Added `$grav['login']->getRateLimiter($context)` function
    * Added events `onUserLoginAuthenticate`, `onUserLoginAuthorize`, `onUserLoginFailure`, `onUserLogin`, `onUserLogout`
    * Logout message is now maintained during session destruction
1. [](#improved)
    * Remember entered username if login fails
    * Improved rate limiter to work without sessions and against distributed attacks
    * Removed `partials/messages.html.twig` and rely on new core version
    * Moved languages from unified file into dedicated language file structure
    * Welcome / Notice / Activation emails now more flushed out and in HTML like Reset Password
1. [](#bugfix)
    * Do not send nonce with activation link, email app can open the link in another browser

# v2.4.3
## 10/11/2017

1. [](#bugfix)
    * Fix an issue when a user only has `groups` and no `access` defined [#134](https://github.com/getgrav/grav-plugin-login/issues/134)
    * Escape untrusted URLs in the template files

# v2.4.2
## 09/29/2017

1. [](#bugfix)
    * Fixed issue with protected page media without access [#132](https://github.com/getgrav/grav-plugin-login/issues/132)
    * Improved validation of email to support RFC5322 [Grav#1648](https://github.com/getgrav/grav/issues/1648)

# v2.4.1
## 09/12/2017

1. [](#bugfix)
    * Fixed an issue with 3rd party login plugins [#130](https://github.com/getgrav/grav-plugin-login/issues/130)

# v2.4.0
## 09/07/2017

1. [](#new)
    * Added the ability to have a custom route for login page, but not redirect
    * Added a new `unauthorized.md` page that can be customized as needed
1. [](#improved)
    * Differentiated between `authenticated` and `authorized`
    * Moved rate-limiting logic to the Login class
    * Much code cleanup and removing of cruft
    * Updated vendor libraries
    * Added Russian translation
1. [](#bugfix)
    * Fixed login JSON response in case of login failure
    * Fixed issue with profile form displaying on login page
    * Store referrer page when trying to access Profile page
    * Fixed error when logging out with an expired session

# v2.3.2
## 06/22/2017

1. [](#bugfix)
    * Grav plugin cli error on password change [#120](https://github.com/getgrav/grav-plugin-login/issues/120)

# v2.3.1
## 05/16/2017

1. [](#improved)
    * Added routes to the Admin blueprints

# v2.3.0
## 04/19/2017

1. [](#new)
    * Added new built-in profile page support
    * Added optional flood protection for password resets and login attempts [#91](https://github.com/getgrav/grav-plugin-login/issues/91)
1. [](#improved)
    * Use new system configuration entries for username and password format
    * Use initialized form object in Twig templates rather than array from page.header
    * Improved alert styling in login templates
    * Added `appends` for number field
    * Added missing `route` options in admin options (blueprints)
1. [](#bugfix)
    * Set cookie path to `/` if `base_url_relative` is empty [#102](https://github.com/getgrav/grav-plugin-login/issues/102)
    * Fixed some redirect logic

# v2.2.1
## 01/24/2017

1. [](#bugfix)
    * Fix login form/status templates displaying user as logged in even if he's not authenticated
    * Use email validation instead of text validation in the forgot password form [https://github.com/gantry/gantry5/issues/1813](https://github.com/gantry/gantry5/issues/1813)

# v2.2.0
## 12/13/2016

1. [](#new)
    * RC released as stable

# v2.2.0-rc.5
## 12/07/2016

1. [](#improved)
    * Added support for hiding `Remember me` checkbox and and `Forgot` button (for Offline functionality)
1. [](#bugfix)
    * Fixed redirect issue in admin plugin

# v2.2.0-rc.4
## 12/04/2016

1. [](#improved)
    * Improved logic for redirect after login to not include login-related pages.

# v2.2.0-rc.3
## 11/26/2016

1. [](#improved)
    * Added some validity checks in the reset password form
1. [](#bugfix)
    * Correctly redirect to the last page visited after login, unless `redirect_after_login` is defined

# v2.2.0-rc.2
## 11/17/2016

1. [](#new)
    * Allow to set permissions using nested array syntax [#96](https://github.com/getgrav/grav-plugin-login/issues/96)
1. [](#improved)
    * Use the same feedback message when resetting the password if the email exists or not. Remove email in the message as we now recover via email, useless
1. [](#bugfix)
    * Fix registration form, fields were not visible [#97](https://github.com/getgrav/grav-plugin-login/issues/97)
    * Do not initialize the user session if the user exists but has no `site.login` permission

# v2.2.0-rc.1
## 11/09/2016

1. [](#new)
    * Allow login via `username` or `email`
    * Only allow password recovery via `email` address

# v2.1.2
## 10/01/2016

1. [](#bugfix)
    * Fixed an old reference to `LoginUtils` and replaced with new `EmailUtils`

# v2.1.1
## 09/08/2016

1. [](#improved)
    * Use better detection for admin allowing multi-site setup with subfolders

# v2.1.0
## 09/07/2016

1. [](#improved)
    * Added support for Grav's autoescape twig setting
    * Dropped unused variable reference
    * Moved Email Utils to Email plugin
    * Updated vendor libraries
    * Allow explicitly showing the login page on pages that are not the Login form template [#11](https://github.com/getgrav/grav-plugin-maintenance/issues/11)

# v2.0.1
## 08/10/2016

1. [](#improved)
    * Added Romanian

# v2.0.0
## 07/14/2016

1. [](#improved)
    * Optimized nonce creation
    * Point account path to core's account stream [#85](https://github.com/getgrav/grav-plugin-login/issues/85)

# v2.0.0-rc.2
## 06/21/2016

1. [](#new)
    * Add an option to login protect a login-protected page media accessed through the page route [#45](https://github.com/getgrav/grav-plugin-login/issues/45)
1. [](#improved)
    * Fixed some language keys
1. [](#bugfix)
    * Correctly show an error message when the reset password form does not provide the correct nonce

# v2.0.0-rc.1
## 06/01/2016

1. [](#improved)
    * French updated
1. [](#bugfix)
    * Enable twig processing in a page #75
    * Deny access to registration when user registration is disabled #72

# v2.0.0-beta.3
## 05/23/2016

1. [](#improved)
    * Added a redirect after activation
    * Changed hardcoded redirect routes to config-based
1. [](#bugfix)
    * Fix a redirect issue #74
    * Don't error if missing a HTTP_USER_AGENT browser string

# v2.0.0-beta.2
## 05/03/2016

1. [](#improved)
    * Improved the login form page once logged in
    * Translate welcome and logout strings
1. [](#bugfix)
    * Fixed logging out on the homepage
    * Fixed an issue in processing user registration

# v2.0.0-beta.1
## 04/20/2016

1. [](#new)
    * Introduce a more flexible Login plugin architecture, which allows separate authentication plugins to hook into the Login events. Separated OAuth to its own plugin.
    * OAuth has been separated to its own plugin, needs to be installed separately and configured. The users account filename format has changed too, to fix an issue that involved people with the same name on a service.
    * The `redirect` option  has been changed to `redirect_after_login`. Make sure you update your configuration file.
1. [](#improved)
    * Add a proper 'Access levels' config section for Login.
    * Various underlying improvements
    * Updated french, added german
1. [](#bugfix)
    * Make username field autofocus
    * Add validation to the password reset form
    * Fixed an issue that allowed a user logged in, without access to the actual permissions set to view a page, to see its content, and the login form again even if already logged in.

# v1.3.1
## 02/05/2016

1. [](#new)
    * Add translations for Username and Password (placeholders are not translated)
1. [](#improved)
    * Improve registration, forgot, reset and login forms accessibility by setting the id attribute
    * Improved french translation
    * Add the correct message type when raising a form processing error
1. [](#bugfix)
    * Show the correct error message when the user is not authorized to view a page
    * Fix showing the OAuth links in the login form

# v1.3.0
## 01/06/2016

1. [](#new)
    * Added a new CLI command to change a user's password
    * Added a new CLI command to edit the user state
1. [](#improved)
    * Improved french translation

# v1.2.1
## 12/18/2015

1. [](#new)
    * Croatian translation
1. [](#improved)
    * Use type `email` in registration form
    * Drop manual validation in registration

# v1.2.0
## 12/11/2015

1. [](#new)
    * Added account activation email upon registration
    * Added forgot password functionality
    * Support ACL from parent page
    * Allow login immediately after account activation
1. [](#improved)
    * Handle admin login page if available
    * Example registration form now provided by plugin
    * Better error handling of registration
    * Tab-based plugin configuration
    * Updated translations
1. [](#bugfix)
    * Prevent failing when no default values are set

# v1.1.0
## 12/01/2015

1. [](#new)
    * Support new **User Registration**
1. [](#improved)
    * Use new security salt for newer and fallback otherwise
    * Composer update of libraries
    * Check for session existence else throw a runtime error
1. [](#bugfix)
    * Fix remember-me functionality
    * Check page exists so as not to fail hard
    * Fix for static Inflector references #17


# v1.0.1
## 11/23/2015

1. [](#improved)
    * Hardening cookies with user-agent and system cache key instead of deprecated system hash
    * Set a custom route for login only if it's not an admin path

# v1.0.0
## 11/21/2015

1. [](#new)
    * Added OAuth login support for _Facebook_, _Google_, _GitHub_ and _Twitter_
    * Added **Nonce** form security support
    * Added option to "redirect after login"
    * Added "remember me" functionality
    * Added Hungarian translation
2. [](#improved)
    * Added blueprints for Grav Admin plugin (multi-language support!)

# v0.3.3
## 09/11/2015

1. [](#improved)
    * Changed authorise to authorize
1. [](#bugfix)
    * Fix denied string

# v0.3.2
## 09/01/2015

1. [](#improved)
    * Broke out login form into its own partial

# v0.3.1
## 08/31/2015

1. [](#improved)
    * Added username field autofocus

# v0.3.0
## 08/24/2015

1. [](#new)
    * Added simple CSS styling
    * Added simple login status with logout
1. [](#improved)
    * Improved README documentation
    * More strings translated
    * Updated blueprints

# v0.2.0
## 08/11/2015

1. [](#improved)
    * Disable `enable` in admin

# v0.1.0
## 08/04/2015

1. [](#new)
    * ChangeLog started...

# v1.3.1
## 02/05/2016

1. [](#new)
    * Add translations for Username and Password (placeholders are not translated)
1. [](#improved)
    * Improve registration, forgot, reset and login forms accessibility by setting the id attribute
    * Improved french translation
    * Add the correct message type when raising a form processing error
1. [](#bugfix)
    * Show the correct error message when the user is not authorized to view a page
    * Fix showing the OAuth links in the login form

# v1.3.0
## 01/06/2016

1. [](#new)
    * Added a new CLI command to change a user's password
    * Added a new CLI command to edit the user state
1. [](#improved)
    * Improved french translation

# v1.2.1
## 12/18/2015

1. [](#new)
    * Croatian translation
1. [](#improved)
    * Use type `email` in registration form
    * Drop manual validation in registration

# v1.2.0
## 12/11/2015

1. [](#new)
    * Added account activation email upon registration
    * Added forgot password functionality
    * Support ACL from parent page
    * Allow login immediately after account activation
1. [](#improved)
    * Handle admin login page if available
    * Example registration form now provided by plugin
    * Better error handling of registration
    * Tab-based plugin configuration
    * Updated translations
1. [](#bugfix)
    * Prevent failing when no default values are set

# v1.1.0
## 12/01/2015

1. [](#new)
    * Support new **User Registration**
1. [](#improved)
    * Use new security salt for newer and fallback otherwise
    * Composer update of libraries
    * Check for session existence else throw a runtime error
1. [](#bugfix)
    * Fix remember-me functionality
    * Check page exists so as not to fail hard
    * Fix for static Inflector references #17


# v1.0.1
## 11/23/2015

1. [](#improved)
    * Hardening cookies with user-agent and system cache key instead of deprecated system hash
    * Set a custom route for login only if it's not an admin path

# v1.0.0
## 11/21/2015

1. [](#new)
    * Added OAuth login support for _Facebook_, _Google_, _GitHub_ and _Twitter_
    * Added **Nonce** form security support
    * Added option to "redirect after login"
    * Added "remember me" functionality
    * Added Hungarian translation
2. [](#improved)
    * Added blueprints for Grav Admin plugin (multi-language support!)

# v0.3.3
## 09/11/2015

1. [](#improved)
    * Changed authorise to authorize
1. [](#bugfix)
    * Fix denied string

# v0.3.2
## 09/01/2015

1. [](#improved)
    * Broke out login form into its own partial

# v0.3.1
## 08/31/2015

1. [](#improved)
    * Added username field autofocus

# v0.3.0
## 08/24/2015

1. [](#new)
    * Added simple CSS styling
    * Added simple login status with logout
1. [](#improved)
    * Improved README documentation
    * More strings translated
    * Updated blueprints

# v0.2.0
## 08/11/2015

1. [](#improved)
    * Disable `enable` in admin

# v0.1.0
## 08/04/2015

1. [](#new)
    * ChangeLog started...
