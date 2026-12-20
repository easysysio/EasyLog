# Users and sign-in

The web UI is behind sign-in. The syslog listeners are not: anything a
registered source sends is stored, whoever is signed in.

## The first admin

On a fresh install, the first visit to `http://<host>:3000/` asks you to
**create the admin account**. Until then, anyone who can reach the web UI could
create it, so do this straight after installing.

## Roles

Every account is an **Admin** or a **Viewer**.

| | Viewer | Admin |
|---|:-:|:-:|
| Every dashboard, the home page, search, raw lines and downloads | ✓ | ✓ |
| Change your own password | ✓ | ✓ |
| Add and remove sources | | ✓ |
| Manage users | | ✓ |

Admins reach **Sources** and **Users** from the gear menu at the right of the
menu bar, apart from the dashboards. Viewers don't have the gear, and EasyLog
refuses those pages and their forms to them, however they're reached.

## Managing users

Admins manage accounts on the **Users** page (gear menu → Users).

*   **Add a user:** a username, a role and a starting password. Usernames are
    up to 64 letters, digits and `. _ - @`, and can't differ from an existing
    one only in capitals.
*   **Change a role:** it applies at once, even to someone already signed in.
*   **Set a new password** for someone who has forgotten theirs (the key
    button). They're signed out everywhere and use the new password from then
    on.
*   **Disable** an account to stop it signing in without deleting it, and
    **enable** it again later. Disabling signs it out everywhere.
*   **Delete** an account. This signs it out everywhere and can't be undone.

Two rules keep you from locking yourself out:

*   There is always at least one enabled admin: the last one can't be demoted,
    disabled or deleted. Make someone else an admin first.
*   Nobody can demote, disable or delete their own account. Another admin can.

## Your own account

Everyone can change their own password under **My account**: click your name in
the menu bar. You need your current password. Your other sign-ins, on other
browsers or devices, are signed out; this one stays signed in.

Passwords are 10 to 72 characters. EasyLog stores only a bcrypt hash of each
one.

## Sessions

A sign-in lasts 12 hours, then EasyLog asks you to sign in again. **Logout**
ends it at once. Sessions survive a restart of EasyLog.

Every form carries a token tied to your session, so another website can't make
your browser change anything in EasyLog. EasyLog also tells browsers not to show
it inside another site's page, and not to keep its pages after you sign out.

## Wrong passwords

Each wrong password waits a second before the answer. After five wrong passwords
for one account from one address, that account is blocked from that address for
up to 15 minutes; after twenty from one address, for any accounts, the whole
address is. A right password clears the count.

A username that doesn't exist takes as long as a wrong password, so the answer
doesn't tell anyone which accounts exist.

!!! note "Behind a reverse proxy"
    EasyLog sees the proxy's address for every visitor. Repeated guessing at
    one account then blocks that account for everyone for up to 15 minutes, and
    heavy guessing blocks everyone.

## If nobody can sign in as an admin

If the admins' passwords are lost, give one of them a new password from the
server's shell. EasyLog has to be stopped first, because only one program can
open its database at a time:

```bash
sudo systemctl stop easylog
sudo easylog --reset-password admin
sudo systemctl start easylog
```

It prints a new random password for that account, enables the account if it was
disabled, and signs it out everywhere. Sign in with it, then change it under
**My account**. If the username is wrong, the command lists the accounts that
exist.

## The audit log

`audit.log` (see [EasyLog's own logs](configuration.md#easylogs-own-logs))
records every sign-in, failed or blocked attempt and sign-out, and every change
to users and sources: who made it, from which address, and what changed.
Recovery-command resets are recorded as made by `console`.

## Upgrading from 0.x

Before 1.0 there was a single account. It becomes an Admin and keeps its
password. Everyone signs in once more after upgrading, because sessions now work
differently.
