---
title: Reset password
cache_control: private, no-cache, must-revalidate

login_redirect_here: false

form:

    fields:
        - name: username
          type: hidden
          id: username
          placeholder: PLUGIN_LOGIN.USERNAME_EMAIL
          readonly: true

        - name: password
          type: password
          id: password
          label: PLUGIN_LOGIN.PASSWORD
          placeholder: PLUGIN_LOGIN.PASSWORD
          autofocus: true
          validate:
            required: true
            message: PLUGIN_LOGIN.PASSWORD_VALIDATION_MESSAGE
            config-pattern@: system.pwd_regex

        - name: token
          type: hidden
---

# [translate=PLUGIN_LOGIN.RESET_PAGE_HEADING /]

## [translate=PLUGIN_LOGIN.USERNAME /]: [uri param="user" /]
