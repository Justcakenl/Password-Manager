# Progress: `cakepass` (CakePass)

Last updated: version 0.5.0 (steps 15 to 18b); content schema still 5.
Repository: `Justcakenl/Password-Manager`, branch `main` (private until it is made public).

## Maintainer checklist: manual testing on a real Arch machine

**Already installed CakePass?** Update and try the new security features:

```bash
cakepass --update        # or run the one-line installer below again
cakepass security        # level, key file, unlock time measured on your laptop
```

Then go through the new "Security levels and key files" checks (step 11) in
the "Testing on Arch" list below. Note: after 0.4.0 has saved your vault once,
CakePass 0.3 can no longer open it (format 3); the `.pre-update-…` copy can.

**First time?** Follow these steps:

1. **Log in to GitHub** (only needed while the repository is private):
   ```bash
   sudo pacman -S --needed github-cli
   gh auth login
   ```
2. **Run the one-line installer**:
   ```bash
   gh api repos/Justcakenl/Password-Manager/contents/install.sh \
     -H "Accept: application/vnd.github.raw" | bash
   ```
   It installs the build tools, downloads the code into `~/cakepass`, builds,
   tests and installs CakePass, and then starts the setup wizard. If something
   fails, copy the error message and open an issue on GitHub. **Keep `~/cakepass`**:
   `cakepass --update` uses it.
3. **In the wizard** choose: animation on or off, the auto-lock minutes, and a
   strong master password (write it on paper too).
4. **Try it** with a throw-away vault first, so the real one stays clean:
   ```bash
   export CAKEPASS_VAULT=/tmp/testvault.enc
   cakepass setup              # answer "Open CakePass now?" with Enter
   #  a → fill in a login → Ctrl+S;  c copies the password (paste it, wait 20 s → empty)
   #  g → generator;  s → settings;  q → quit
   cakepass add Test --generate
   cakepass get Test           # the commands still work as before
   cakepass info
   unset CAKEPASS_VAULT
   ```
5. **Go through the "Testing on Arch" list below** and tick what works.
6. Make a first backup of the real vault (README, "Backups").
7. When happy there is nothing left to do: `cakepass --update` keeps the
   installation current.

## Done

- [x] **Step 1 – Crypto core**: `secure_mem` (wiping allocator, mlock buffer,
  core dumps off), `crypto` (Argon2id + XChaCha20-Poly1305), `format` (versioned
  header as associated data). Tests with the official Argon2id test vector from
  RFC 9106 and tests where every bit flip and every truncated length must fail.
- [x] **Step 2 – Storage and vault model**: `vault` and `storage` (XDG path,
  directory 700/file 600, atomic writes with fsync, automatic `.bak`, `flock`
  plus detection of concurrent changes, symlinks refused).
- [x] **Step 3 – CLI**: `add`, `get`, `edit`, `rm`, `list`, `search`, `generate`,
  `passwd`, `export`, `import`, `import-csv`, `info`, `shell`, `completions`.
  Clipboard via wl-copy/xclip, cleared after 20 s.
- [x] **Step 4 – Packaging and delivery**: PKGBUILD, README, MIT license, a
  security review with three problems found and fixed.
- [x] **Step 5 – Second encryption layer**: HKDF-derived item key; content of
  every item encrypted per field. Memory scan of an open vault: 0 readable copies.
- [x] **Step 6 – More item types + login screen**: API keys and secure notes;
  username and URL encrypted as well (schema 3); 3D login screen; cleared
  screen and scrollback on locking.
- [x] **Step 7 – Update system**: `cakepass --update` (git + makepkg, extra
  backup, restore on failure, never opens the vault), daily check with a
  systemd timer, `cakepass --version` shows the commit. Repository is private
  (checked).
- [x] **Step 8 – Installer, setup wizard, English**:
  - `install.sh`: the one-line installer (works with the script on stdin, as
    `curl | bash` does). It checks the system, installs tools with pacman,
    clones the private repository with *your* GitHub access (gh, SSH or login
    prompt), runs `makepkg -si`, and starts `cakepass setup`. Options `--yes`,
    `--no-setup`, `--dir`, `--branch`, `--uninstall`. Wrapped in `main()` so a
    truncated download never runs half a script.
  - `cakepass setup`: first-time wizard – animation on/off, auto-lock minutes,
    master password (with strength check). Works from stdin too. If a vault
    exists it only asks the first two questions.
  - `cakepass config` / `cakepass config set animation on|off` /
    `cakepass config set lock-timeout <minutes>`; settings in
    `~/.config/cakepass/config`. Animation off = a still logo. `cakepass` with no
    vault starts the wizard in a terminal.
  - **Everything is in English now**: all code, comments, messages, tests,
    README, design doc and packaging files. Fixed cryptographic labels
    (HKDF info strings, file magic `KLUISVLT`) are deliberately unchanged so
    existing vaults keep opening. The backup copies made by `--update` are now
    called `vault.enc.pre-update-<time>`.

- [x] **Step 9 – English commands, e-mail addresses, generate + edit + save**:
  - The command is now **`cakepass`** (it was `kluis`, Dutch for "vault"): binary,
    package, settings folder, environment variables (`CAKEPASS_VAULT`, …) and the
    systemd timer. An existing `~/.local/share/kluis`, `~/.config/kluis` or
    `~/.cache/kluis` folder is **moved automatically** to `cakepass` the first
    time the new program runs, and the installer removes the old `kluis` package
    first. All sub-commands and options were already English.
  - **E-mail addresses**: logins and API keys have an encrypted e-mail field
    (`add -e`, `edit -e`, `get --copy-email`; searchable; CSV import reads an
    `email` column). Content schema 4; vaults of schema 1–3 upgrade
    automatically when opened.
  - **Generate → edit → save**: in a terminal `generate`, `add --generate`,
    an empty password in `add`, and `edit --generate` show a menu (view, edit =
    type your own, regenerate, copy, save/quit). New: `cakepass generate --save
    NAME`. Without a terminal nothing changes (scripts keep working).
  - **Encryption check**: a new test adds every kind of data (login, API key,
    note, e-mail, tags, notes), edits, exports and changes settings, then reads
    **every file the program wrote** and finds no readable data; all files are
    private (no group/other access). Memory scan of an open vault: username,
    e-mail, URL, password, API key and notes found 0 times (the item *name* is
    found, as expected).

- [x] **Step 10 – The screen with arrow keys (TUI), version 0.3.0**:
  - `cakepass` now opens, after the login screen, a full-screen view you use with
    the arrow keys, Enter, Esc and a few letters shown at the bottom (`?` = help):
    tabs All/Logins/API keys/Notes, a list, a details pane (passwords, keys and
    notes as dots until you press Enter; they hide again after 10 s), live search,
    copy (`c`/`u`/`m`, cleared after 20 s), add/edit form (Ctrl+S saves, Ctrl+R
    shows the password, Ctrl+G opens the generator), delete with confirmation
    (default "no"), the generator (`g`; Enter saves a new login, like
    `generate --save`), settings (`s`: animation, auto-lock, change master
    password with re-confirmation and strength check, vault/version info), lock (`l`)
    and quit (`q`, Ctrl+C).
  - **No new dependency**: written on `libc` and ANSI escape codes (raw mode,
    alternate screen, bracketed paste, a cell grid that sends only what changed).
    Release binary +4 %. ASCII fallback without UTF-8, monochrome with `NO_COLOR`.
  - The line mode is now `cakepass shell` (or `cakepass --no-tui`); pipes,
    `TERM=dumb` and windows under 60×16 use it automatically. After the setup
    wizard CakePass offers to open the screen right away.
  - Security: only what is on screen is decrypted (per frame), revealed secrets
    are never kept, the frame and output buffers are wiped, the terminal is
    always restored (exit, error, panic, signals), idle lock also after a laptop
    slept, and when another window changed the vault you can reload it without
    losing what you typed. Memory scan (release build) after reveal, hide and
    edit: password, API key, notes, username, e-mail and URL found 0 times as
    readable text.
  - Tests: key parser, text fields, frame diff, layouts at several sizes, every
    screen, and the whole state machine against a real temporary vault; plus
    `tests/tui.rs`, which runs the real program in a pseudo-terminal (add an item
    with the arrow keys and verify it with `cakepass get`, paste, auto-lock,
    Ctrl+C/SIGTERM restore the terminal, resize, the line-mode fallbacks).

- [x] **Step 11 – Security levels, key files, passphrase offer (version 0.4.0)**.
  Release notes:
  - **Added – security levels.** `standard` (Argon2id 64 MiB), `high` (256 MiB,
    the new default for new vaults) and `maximum` (1 GiB), all t=3, p=4.
    `init`/`setup --level …`; the `--kdf-*` flags still override. The setup
    wizard asks for the level and measures the unlock time on this computer
    once one is chosen. Existing vaults keep their settings.
  - **Added – `cakepass security`.** Shows the level (or "custom"), Argon2
    settings, key file and the unlock time measured now; `--level`,
    `--new-keyfile PATH` and `--no-keyfile` re-key the vault with the same
    master password (fresh salt, all items re-sealed, `.bak` re-encrypted),
    also inside `cakepass shell`.
  - **Added – key files.** `cakepass keyfile create PATH` (64 random bytes,
    never overwrites, mode 600). A vault can require a key file: its pepper
    (BLAKE2b-256 with the label "cakepass keyfile v1") is Argon2id's secret
    input. Given with `--keyfile PATH`, `CAKEPASS_KEYFILE` or the `keyfile`
    setting (`cakepass config set keyfile PATH|none`; only the path is stored).
    Read before the password prompt; clear messages when it is missing,
    unreadable (USB stick not plugged in), a symlink, not a regular file, empty
    or over 1 MiB; a warning when others can read it or it sits next to the
    vault. A wrong key file gives the same error as a wrong password.
  - **Added – memory guard.** Argon2 never runs when it would need more than
    75 % of the free memory (`MemAvailable`): a clear message instead of the
    OOM killer, when opening, creating, re-keying and measuring.
  - **Added – passphrase offer.** The setup wizard offers to make a 7-word
    EFF passphrase (≈ 90 bits), shows it once ("write it down now") and asks to
    type it back before the vault is created; it clears the screen afterwards.
  - **Added – screen mode.** A "Security level" row in settings (← → choose,
    measured the first time a level is shown, Enter applies after the master
    password); key file status; re-checks, password change and reload re-read
    the key file.
  - **Changed – file format 3.** A flags byte (bit 0: key file required) in the
    authenticated header. Formats 1 and 2 stay readable; a format 2 vault is
    written as format 3 on its next save (reading alone does not rewrite it).
    **CakePass 0.3 cannot open format 3.**
  - **Changed.** Export files use the vault's Argon2 settings (never lighter
    than Standard); `info` shows the level and key file; `UnlockedVault::
    change_password` became `rekey`; `KdfParams::DEFAULT` became `STANDARD`
    (plus `HIGH`, `MAXIMUM`) and `weaker_than_default` became
    `weaker_than_standard` (same behaviour: a warning below Standard).
  - **Security.** The `blake2` `zeroize` feature (no new crate) wipes the
    BLAKE2b state Argon2 uses for its first hash, and the stack is scrubbed
    after each Argon2 run. Memory scan of the release build with a key-file
    vault, idle and unlocked (line mode and screen mode, also after re-keying):
    master password, key file bytes (or any 16-byte piece) and pepper found 0
    times. New "How strong is this, really?" section in the README.
  - Tests: known-answer vectors from the reference Argon2 C code (with a
    secret) and Python's BLAKE2b; format 3 bit flips, truncations, flag
    tampering, v1/v2 → v3; key-file file rules; re-keying; the memory guard;
    the wizard via pipes (passphrase typed back, key file); pseudo-terminal
    tests for the settings row and logging in with a key file.

- [x] **Step 12 – Bank cards, SSH keys and two-factor codes (TOTP)**:
  - **Bank cards** (`--type card`): cardholder name, card number (the secret:
    hidden prompt, copied by `get`, shown by `--show`), expiry date, security
    code (CVV, hidden), notes and tags. `edit --expiry`, `--cvv`, `--password`
    (a new card number); the interactive edit asks per field.
  - **SSH keys** (`--type ssh-key`): private key (multi-line, pasted; the
    secret), public key, passphrase (hidden), host, notes and tags.
    `get --copy-public` copies the public key; `edit --public-key`,
    `--key-passphrase`, `--password` (a new private key), `--url` (the host).
  - **TOTP** on any item: `add --totp` / `edit --totp` ask (hidden) for the
    base32 secret or an `otpauth://totp/…` link (algorithm SHA1/SHA256/SHA512,
    digits and period from the link; RFC 6238 defaults otherwise); `edit
    --no-totp` removes it. `get --totp` computes the current code, shows the
    seconds left and copies it (cleared after 20 s). The secret is checked when
    it is stored; codes are never stored. New module `src/totp.rs`.
  - **CSV import** reads a TOTP column (`login_totp`, `TOTP`, `otpauth`, …);
    an unusable value (Steam, `hotp`) is left out with a warning, the item is
    still imported.
  - **Screen mode**: Cards and SSH tabs; the form has the per-type fields (CVV
    and passphrase masked like the password, "(unchanged)" when editing, the
    private key is a multi-line field); details show the new fields; `t`
    shows and copies the TOTP code (computed per frame, hidden after 10 s or
    when the selection changes), `p` copies a public key. A multi-line masked
    field now puts the cursor on the right column.
  - **Content schema 5**: five new encrypted fields (expiry, CVV, TOTP secret,
    public key, key passphrase), each through `ItemKey::seal`/`open`, in
    `validate()`, `reseal()` and `merge()`'s duplicate check. Schema 1–4
    vaults upgrade automatically when opened (schema 4 gains five encrypted
    empty fields); the file format (3) is unchanged.
  - **New dependencies**: `hmac` 0.13 and `sha1` 0.11 (RustCrypto, with their
    `zeroize` feature; `sha2` got its `zeroize` feature too). Base32 is our own
    (about 35 lines, an encoding, not a primitive).
  - Tests: the RFC 6238 Appendix B vectors (SHA-1, SHA-256 and SHA-512, 8
    digits, all six timestamps), the RFC 4226 Appendix D HOTP values, the
    RFC 4648 base32 vectors, otpauth parsing and refusals, `Debug` never
    shows a secret; encryption round trip per new type, re-sealing, merge,
    validation of tampered content, migration 3 → 5 and 4 → 5 (also through
    a real schema-4 vault file of 0.4); CLI add/get/edit for cards, SSH keys and
    TOTP, the CSV TOTP column, and no readable card/key/TOTP data in any file
    written; screen-mode unit tests and a pseudo-terminal test (add a card and
    an SSH key with the arrow keys, read the TOTP code, check with `get`).

- [x] **Step 13 – Password health check, identity documents, favorites,
  clipboard time, man page** (no new content schema: still 5):
  - **`cakepass audit`** (alias `health`): weak, reused, stale and empty
    passwords and API keys, offline. Weak = the same zxcvbn estimate and
    `MIN_SCORE` (3 of 4) as master passwords; reused = constant-time
    comparison of the decrypted secrets, as `merge` does; stale = not
    changed in more than 365 days (`--older-than DAYS`); empty = no
    password. Logins and API keys only. Prints item names and counts only,
    exit code 0. New library module `src/audit.rs`.
  - **Identity documents** (`--type identity`; also `id`, `passport`,
    `iban`, `licence`, `membership`): full name, the number (hidden prompt;
    the secret that is copied and shown with `--show`), who issued it, an
    expiry date, notes, tags. `edit --password`, `--expiry`, `-u`, `--url`;
    the interactive edit asks per field. No new encrypted field: full name =
    `username`, number = `password`, issuer = `url`, and the `expiry` field
    of cards.
  - **Favorites**: `edit --favorite` / `--no-favorite`, `list --favorites`
    (`-f`), "Favorite: yes" in `get`. In the screen `f` pins or unpins; a ★
    (`*` without UTF-8) before the name, favorites first in the list. A
    plain flag next to the tags: old vaults simply have none.
  - **Clipboard time**: `cakepass config set clip-time SECONDS` (5 to 300,
    default 20), stored as `clip_time_seconds` in the settings file, used by
    `get`, `generate` and the screen (its countdown too). The clearing helper
    receives the time as an argument and clamps it again.
  - **Man page**: `cakepass man` prints roff made by `clap_mangen` from the
    clap definition; the PKGBUILD installs it as `cakepass.1`, next to the
    shell completions it already installed.
  - **Screen mode**: an IDs tab (the tab bar keeps its counts in 80 columns
    with a narrower gap), the identity fields in the form, the details pane
    and the help page; the type chooser fits six types in 60 columns.
  - **New dependency**: `clap_mangen` 0.3 (the clap project's man page
    generator, same family as `clap_complete`).
  - Tests: audit (every category, exact reuse groups, a wrong key is an
    error, the report holds no secret; through the CLI: no fed-in secret
    anywhere in stdout or stderr), identity round trip / re-key / search,
    favorites (not serialized while false, an old vault opens as is, pinning
    keeps the date, kept through re-keying, not part of duplicate
    detection), clip-time parsing, bounds and clamping, the settings file;
    CLI tests for identities, favorites, audit, `config set clip-time` and
    the man page, plus a test with a stand-in `wl-copy` that proves the
    clipboard is cleared after the configured 5 s (not the default 20);
    screen-mode tests (identity form, `f`, the star and its ASCII fallback,
    the countdown with another clip time) and a pseudo-terminal test.
  - Fixed a rare flaky test from step 12: it looked for the CVV "737" in the
    vault JSON, which random base64 ciphertext can contain (about 0.6 % of
    runs); short values are now matched as whole JSON strings.

- [x] **Step 14 – Editable screen tabs** (no vault change; content schema
  still 5):
  - **Hide the tabs you do not use**: a Tabs row in the screen's settings
    (`s`): ← → choose a type, Enter or Space shows or hides its tab (✔ / ✖,
    `+` / `x` without UTF-8; one type at a time in a narrow window). The
    same setting from the command line:
    `cakepass config set hidden-tabs api,ssh-key` (any name `--type`
    takes), `none` or an empty value shows them all again.
  - Stored as `hidden_tabs=api,ssh-key` in the settings file, next to
    `clip_time_seconds`; no line while nothing is hidden. A bad value in the
    file means nothing hidden.
  - **All** cannot be hidden (`config set` refuses it with a clear
    message). Hiding a tab hides no item: they stay under All, and `list`,
    `search`, `get`, `audit` and the line mode never read this setting.
    ← → and Tab skip hidden tabs; when the tab you were on is hidden, the
    list goes to All.
  - Tests: parsing (names, aliases, order, repeats, `all`, typos), the
    settings file; a CLI test that `list`/`search`/`get`/`shell`/`audit`
    still show an item of a hidden type; screen-mode tests (the Tabs row,
    skipping, every tab hidden, ASCII and 60 columns); a pseudo-terminal
    test that reads the setting at start. Four existing settings-screen
    tests now step past the new row.

- [x] **Desktop entry and app icon** (packaging only, with step 14):
  `packaging/cakepass.desktop` (`Exec=cakepass`, `Terminal=true`,
  `Icon=cakepass`) and the app icon in `assets/icons/` (SVG and 32/256/512 px
  PNG, copied unmodified from the maintainer's `CakePass-logo/` set; source
  and checksums in `assets/icons/README.md`). The PKGBUILD installs them
  into `/usr/share/applications` and the hicolor icon theme and now depends
  on `hicolor-icon-theme`, which owns those folders; pacman's
  `gtk-update-icon-cache` and `update-desktop-database` hooks refresh the
  caches. `tests/packaging.rs` checks that every file the PKGBUILD installs
  exists with mode 0644, that each PNG has the size of its folder, and the
  desktop entry's keys.

- [x] **Security-audit fixes** (after the security audit of this branch):
  - **Copied secrets are marked sensitive.** `wl-copy --sensitive` offers
    the `x-kde-passwordManagerHint` type, so clipboard histories that
    respect it (KDE Klipper; Omarchy's, whose `capture.sh` otherwise saved
    every copied password into a 0644 JSON file before CakePass cleared
    the clipboard) skip the entry. Checked on Omarchy: the type is listed,
    a watcher sees `CLIPBOARD_STATE=sensitive`, and the history file does
    not change. Only wl-clipboard 2.3+ knows the option; an older `wl-copy`
    (found from its `--help`) copies without it instead of failing. `xclip`
    cannot offer the hint next to the text (tested: a second `-t` replaces
    the first, so `TARGETS` then lacks every text type), so X11 stays a
    documented limitation.
  - **The SSH private key is hidden while typed in the line mode.**
    `add --type ssh-key` and `edit --password` read it with
    `prompt::hidden_multiline`: echo and the terminal's line editing off
    (as `rpassword` does for one line), each line only shows a `│`, the
    terminal is restored afterwards and on Ctrl+C (which cancels). Same
    end rules as notes (a line with only a dot, or Ctrl+D); from a pipe
    nothing changes. The screen's form already hid it. Tests: the editing
    rules byte by byte, and two pseudo-terminal tests (a pasted key never
    appears in the output and is stored exactly; Ctrl+C leaves echo on).

- [x] **Installer: a choice about the desktop shortcut.** After installing,
  `install.sh` asks "Add CakePass to your application menu (a desktop
  icon)? [Y/n]" (Enter = yes; asked only in a terminal and without
  `--yes`, which keeps it). No, or `--no-shortcut`: it removes
  `/usr/share/applications/cakepass.desktop` with sudo (the icon files
  stay) and says how to keep it out for good: an update reinstalls the
  file, unless `NoExtract = usr/share/applications/cakepass.desktop` is in
  `/etc/pacman.conf`. `--uninstall` already removes the whole package,
  this file included. Tests: kept with `--yes` and without a terminal,
  removed with `--no-shortcut`, and the question answered with Enter and
  with `n` in a real terminal.

- [x] **Fixed: closing the window could end in a kill by SIGHUP** (a race
  that existed before step 12; seen as a rare failure of
  `ctrl_c_and_signals_restore_the_terminal` when `makepkg` ran the whole
  suite). Root cause, measured with temporary instrumentation (signal and
  exit-path order recorded in atomics, the handler's thread id via
  `gettid`): closing a pty wakes the program's `poll` with POLLHUP
  *before* the kernel sends the SIGHUP of that hangup. Usually the SIGHUP
  is already pending when `poll` returns, and the handler runs first; under
  load it can come later. In every killed run the loop had ended on POLLHUP
  with no SIGHUP handled, the vault had been wiped, the old (default)
  actions had been put back, and the late SIGHUP then killed the process in
  the rest of its exit, before it was done (the screen buffers were only
  wiped after that point, so they may not have been). The
  watchdog thread was ruled out: every handled SIGHUP ran on the main
  thread, and the handler is process-wide anyway (`start_watchdog` runs
  before `Terminal::enter`, so the signal mask plays no part).
  Fix (`src/cli/tui/term.rs`): a hangup (POLLHUP, EOF, EIO or SIGHUP) is
  remembered and SIGHUP is then left ignored instead of reset to the
  default; and the screen buffers are wiped *before* any old signal action
  comes back. Test: `a_late_sighup_after_closing_the_window_does_not_kill_the_clean_exit`
  holds the program (debug-only hook `CAKEPASS_TEST_AFTER_LEAVE`) right
  after it left the screen mode and sends a SIGHUP then: before the fix
  it died by signal 1 every time, now it exits 0. Stress test of all of
  `tests/tui.rs`: before, 1 failure in 24 runs one at a time, and 14 of 151
  hangups killed with three loops side by side; after, 150 of 150 runs
  with three loops side by side and 100 of 100 one at a time.

- [x] **AUR package `cakepass-git`** (`packaging/aur/PKGBUILD` +
  `.SRCINFO`): builds the newest commit of `main` from GitHub
  (`git+https://…#branch=main`), with a real `pkgver()` (Cargo.toml
  version + commit count + short hash, e.g. `0.4.0.r20.98a672d`),
  `provides=cakepass`, `conflicts=(cakepass kluis)`. Same build, tests and
  files as `packaging/arch/PKGBUILD`, except `source-dir` and the update
  timer (`cakepass --update` rebuilds a local checkout; for this package
  the AUR helper updates, `yay -Syu --devel`). `tests/packaging.rs`
  compares the two `package()` functions file by file and checks that
  `.SRCINFO` matches the PKGBUILD. Proven end to end with a real `makepkg`
  (with `check()`, and again `--nocheck` after a new commit) against a
  `file://` copy of this repository; the GitHub URL itself only works once
  `main` is pushed.

- [x] **Step 15: a 2FA tab in the screen** (branch `feature/2fa-tab`, from
  `main`), asked for as "like Proton Authenticator". A new `Tab::TwoFactor`
  ("2FA", last in the tab bar, so ← from All reaches it) lists every item
  with a TOTP secret, of any type. Each row: name, account (username, or
  the host of an SSH key), the current code in two halves (`287 082`) and
  the seconds left, red in the last 5. The details show the code and the
  **next code**. Enter and `c` copy the code there (`t` everywhere, as
  before); `v` still shows the password. Search, favorites and paging work
  as in the other tabs. Empty: "No two-factor codes yet" with the
  `cakepass edit NAME --totp` hint. Codes are computed per frame from the
  decrypted secret (`Totp`/`TotpCode` are `ZeroizeOnDrop`; the grouped text
  is `Zeroizing`), never kept; under any dialog they are dots and the
  details fall back to "set (t shows it)". The tab bar now keeps 12 columns
  for the search instead of 18, so all eight tabs keep their counts in 80
  columns. Files: `src/cli/tui/app.rs` (`Tab::TwoFactor`, `Tab::shows`),
  `src/cli/tui/screens/main.rs` (`draw_code_rows`, keys, hints, details),
  `src/cli/tui/screens/dialog.rs` (help). Tests: two new
  (`the_2fa_tab_lists_every_code_like_an_authenticator_app`,
  `the_2fa_tab_without_codes_says_how_to_add_one`), and the tab-order
  tests updated for the eighth tab (`tests/tui.rs`
  `hidden_tabs_from_the_settings_file`;
  `with_every_type_tab_hidden_only_all_and_2fa_are_left`). Waits for
  code review and security audit.
  **Setting it up in the screen (asked for next):** every add/edit form
  has an optional, hidden "2FA secret" field (`Field::Totp`, before
  Notes; all types, like the CLI). It works like the CVV: dots,
  "(unchanged)" when editing, Ctrl+R shows it, Ctrl+U + save removes the
  code. It is checked with `Totp::parse` before saving, so a typo gives
  "Not a valid 2FA secret: …" (the library's reason, never the input) and
  the cursor goes back to the field; the save message adds "Its 2FA code
  is in the 2FA tab." On the 2FA tab `a` (or `n`) opens a new `Picker`
  dialog (`dialog.rs`): "+ New login" and every item without a code;
  typing narrows it; Enter opens that item's edit form on the 2FA field
  (`App::open_edit_at`), or the add form for a new login. A form error now
  clears a message that would be drawn over it. Tests: three new
  (`add_a_2fa_code_from_the_2fa_tab`,
  `a_new_login_with_a_2fa_code_and_removing_a_code`, and the empty-tab
  text), three form walks updated for the extra field
  (`add_a_login_with_the_form`, `add_an_api_key_by_pasting_and_a_note`,
  `tests/tui.rs` `add_an_item_with_the_arrow_keys_then_read_it_with_the_cli`).
  Then (after both approved `cadca72`): `Totp::parse_new` with a minimum
  of 10 bytes for new secrets (see "Decisions made"), tests in
  `totp.rs`, the form test and `tests/cli.rs`; the README says the 2FA tab
  shows every code and the next one at once; a code that cannot be
  decrypted says "can't decrypt" (fits the code column). The security review's
  last nit is fixed too: the too-short message rounds the base32 count up
  ((n * 8).div_ceil(5)), so 4 bytes reads "about 7 characters", not 6.
  Not in this step: scanning a QR code (no camera or image code in
  CakePass; if ever, via an outside tool such as `zbarimg` and `parse_new`,
  never an image library inside the process), a warning for short secrets
  on CSV import, and a login with only a 2FA code and no password (a login
  still needs a password, as before).

- [x] **Step 16a: escape codes via an imported export** (branch
  `fix/16a-import-escape-codes`, from `feature/2fa-tab`; finding 1 of
  the security audit, rated medium). A crafted `cakepass import` file
  (not CSV: CSV import already strips control characters) could put
  terminal escape codes (e.g. OSC 0 window title, OSC 52 "write the
  clipboard") into username/URL, which `list` and `search` printed raw.
  Fixed on both sides:
  - **In**: `Vault::merge` first checks every incoming item with
    `Entry::check_incoming` (the setters' rules: name and tags as in
    `validate`, `validate_line` for username, e-mail, URL, expiry, CVV,
    public key; notes only `\n`/`\t`; `MAX_FIELD_LEN` for password,
    passphrase, notes; TOTP `validate_line` + lenient `Totp::parse`). One
    bad item refuses the whole import ("item 'X' has an invalid
    username; nothing was imported", never the value), and merge restores
    the vault if anything fails half-way, so the file is not touched.
    `Vault::from_json` for our own vault is NOT stricter: a vault that
    already holds such a value must still open.
  - **Out**: every place that prints a decrypted one-line value, checked
    by grepping every decrypted accessor in `src/cli` and `src`:
    `print_table` (`list`, `search`, `list --favorites`): username and URL
    now through `ui::safe` before measuring/cutting; `edit`'s questions
    ("Username [current]:" etc.): the current username, e-mail, URL,
    expiry and public key through `ui::safe`. Already safe: `get` (`value`,
    `field_block`, `field_verbatim`), the e-mail warning, the audit
    (names only, validated), copy messages (no value), the line mode (uses
    the same commands), the screen (`Grid::print` turns control
    characters into `?`).
  Tests: `an_import_with_escape_codes_or_other_bad_values_is_refused_whole`
  (vault.rs: every sealed field found from the JSON; password and
  passphrase may hold any character; too long; bad TOTP; all-or-nothing),
  `an_export_with_escape_codes_is_refused_and_never_printed` (tests/cli.rs:
  a real export re-sealed with OSC 0/OSC 52 in username/URL; import fails,
  no 0x1b in the output, vault file byte-identical; the same file opened as
  a vault: `list`, `search`, `get`, `edit` print no 0x1b). Both checked to
  fail without the fix (import succeeded; `list` printed the escape).
  `every_encrypted_field_is_validated_resealed_and_merged` now uses a real
  TOTP secret as the "different" value (imports check it).
  After the security review (low): `validate_line` trims before it
  looks for control characters, so `\r`, `\x0b`, `\x0c` and U+0085 at
  either end of a one-line field or the TOTP secret slipped through. The
  check now demands the value be exactly what a setter would store
  (`is_ok_and(|t| t == v)`, as for tags); setters and migrations trim, so
  real exports pass. Tested per field with `x\r`, `\u{85}x`, `\u{b}x`,
  `\u{c}x\r` (fails without the fix). The item name in the message is cut
  to 40 characters (the code review). README: an export from an older
  CakePass with a value today's setters refuse is refused as a whole.

- [x] **The version on the opening screen** (`da8f98c` cherry-picked onto
  this `main`; approved by the code review and the security review). The version
  (`logo::VERSION`, "v0.4.0") shows small (dim) and centered under the
  tagline (login, setup, `cakepass logo`), and in the title bar as
  "v0.4.0 · locks in 4:59" when the subtitle keeps its full width.

- [x] **Step 17: sharing items with another CakePass** (branch
  `feature/share-items`, from `fix/16b-rekey-pre-update-copies`). Asked
  for by the user, with the file sent by hand ("Signal, mail, USB");
  CakePass stays offline.
  - `cakepass share NAME... --to FILE` and `x` in the screen: a NEW file
    (never overwrites, 0600) with only those items, in the export format
    (`UnlockedVault::share_to` → `Vault::subset`, sharing
    `write_with_password` with `export_to`; Argon2 at `export_params`, so
    never lighter than Standard). The password is a generated 6-word
    diceware passphrase (about 77 bits), shown once; you cannot choose one.
    Warnings when an item carries a 2FA secret or a private SSH key.
  - Receiving: the existing `cakepass import` (with step 16a's checks), and
    `i` in the screen (file, then its password; Argon2 runs as a task with
    "Opening the file…"; a wrong password keeps the dialog; a file that
    needs a key file is sent to the command line).
  - `x` and `i` are now shortcuts in the list, so they no longer start a
    search (capitals still do), like `f` before.
  Tests: tests/cli.rs `share_some_items_with_another_cakepass` (unknown
  name refused before writing, duplicates once, 2FA warning, 6 words, no
  plaintext in the file, 0600, no overwrite, master password does not open
  it, share password does, only the chosen items arrive, again = 0 added);
  app/tests.rs `share_an_item_and_add_it_in_another_cakepass` (screen: x,
  path, the password dialog, existing file refused; i in another vault,
  wrong then right password, the item arrives, nothing else).
  Review (security review, code review) asked for changes, now done:
  - 2FA secrets stay home by default (`Vault::share_subset` seals an empty
    one); `--with-totp`, or in the screen a question before writing with
    "Leave it out" as the default.
  - `cakepass share` refuses without a terminal on stdout/stdin (nothing on
    stdout, no file); in a terminal: Enter, then screen and scrollback are
    cleared. The screen's `Message` wipes its lines on drop.
  - Favorite off, created/modified = now; suggested file name with the date;
    Argon2 always `KdfParams::STANDARD`; after an import (CLI and `i`) an
    offer to overwrite and delete the file (default keep); paths through
    `ui::safe`; README notes that `x`/`i` no longer start a search.
  Tests: vault.rs `a_share_holds_only_the_chosen_items_without_personal_marks`,
  tests/cli.rs `share_refuses_to_print_its_password_into_a_pipe`,
  tests/tui.rs `share_items_in_a_terminal_and_add_them_elsewhere` (pty:
  2FA left out, password gone after the scrollback clear, import elsewhere),
  app/tests.rs `share_an_item_and_add_it_in_another_cakepass` (no item name
  in the file name, favorite not shared, delete offer: keep / delete) and
  `sharing_leaves_the_2fa_secret_out_unless_you_say_so` (both answers,
  Standard KDF). The flaky wrapped-text assertion now checks the prompt's
  own lines.
  Second round (security review, code review), after merging the 16b
  follow-up into this branch:
  - `ClearScreenGuard` (commands.rs) is made before the password is
    printed: on drop, and on Ctrl+C while it lives (a SIGINT handler that
    only calls write(2) and _exit(130)), screen and scrollback are cleared.
  - `share` also needs stderr in the terminal (the clearing goes there), so
    `2>/dev/null` is refused before anything is made or shown.
  - `VaultPaths::owns` (keyfile::same_file against the vault, `.bak` and
    every pre-update copy): after importing one of those, CLI and screen
    do not offer to overwrite and delete it.
  Tests: tests/tui.rs `share_items_in_a_terminal_and_add_them_elsewhere`
  (also Ctrl+C at the question: exit 130, password gone after the last
  clear; and `2>/dev/null`: refused, no file), `Pty::spawn_with`;
  `importing_the_vaults_own_backup_does_not_offer_to_delete_it` in
  tests/tui.rs and app/tests.rs (both checked to fail without `owns`).
  Remaining risk (accepted by the security review): only SIGINT clears the share
  password; after Ctrl+\\ (SIGQUIT) or `kill` it stays in the scrollback.
  Test fix (found by the code review): the two "6 words" checks split on
  `-`, but four list words have a dash themselves (`drop-down`, `felt-tip`,
  `t-shirt`, `yo-yo`), so about 0.3% of runs counted 7. They now accept 6
  to 12 parts.

- [x] **Step 18: a word of your own in the generator** (branch
  `feature/own-word-in-generator`, from ADMIN `main` `ffc16d1`; asked for
  by the user: "type your own word and it generates the other characters
  around it").
  - Library (`generator.rs`): `generate_password_with` /
    `generate_passphrase_with(opts, Some(word))` put the word at a random
    place in the middle: at least a quarter of the random characters (at
    least 1) on each side, as the user asked ("jvsdnb#U*#!*(word)28884218hje");
    in a passphrase as one extra word between the others, never first or
    last. The random part keeps its full length
    and `entropy_bits` still counts only that part: the word may be
    guessable, so it adds no strength and the password is never weaker
    than without it. `check_own_word`: 1 to 32 characters, no control
    characters, no spaces at the ends.
  - CLI: `--own-word` on every command with generator options
    (`generate`, `add`, `edit`), via `Recipe::generate(own)`; a note says
    the strength counts only the random part. After review
    (security review, code review): `require_equals`, so `--own-word`
    alone asks for the word hidden once before anything else
    (`commands::ask_own_word`, out of the shell history) and
    `--own-word=WORD` gives it directly; `check_own_word` also refuses
    invisible characters (zero-width, direction marks, BOM, soft hyphen,
    variation selectors, tag characters) and spaces other than the plain
    one. The screen's "A word of your own" dialog is masked (dots, also
    the filled-in current word) unless the generator shows the password
    (`v`).
  - Screen: an "Own word" row (password and passphrase) and `w`: a dialog
    (filled in with the current word; empty removes it). Shown as dots
    unless `v`; kept in `GenPrefs.own_word` (`Zeroizing`, left out of
    `Debug`) while CakePass is open, never saved. A word that is not
    allowed changes nothing and shows the reason.
  Tests: generator.rs `your_own_word_goes_in_at_a_random_place_and_the_rest_stays_random`
  (every middle place reached and nothing outside it, also at the minimum
  length; random part full length; passphrase one extra word, never
  first or last) and `your_own_word_is_checked`; screens/generator.rs
  `a_word_of_your_own` (row and `w`, bits unchanged, kept on `r`, bad word
  refused, passphrase, empty removes, not in Debug); app/tests.rs
  `generator_with_a_word_of_your_own` (dots, v shows, saved as a login,
  remembered); tests/cli.rs `generate_with_a_word_of_your_own` (length,
  bits of the random part, passphrase, escape code refused). Seen in tmux
  at 80×24.

- [x] **Step 18b: the own word is never the master password** (branch
  `fix/own-word-not-master`, from ADMIN `main` `76f627a`; raised by
  the second security review, the code review and the security review after step 18). A word of
  your own goes into a password that is sent to a website, so a master
  password typed there out of habit would leak.
  - `ask_own_word(g, uv)` no longer runs before the unlock: `add`/`edit`
    ask it in `execute` (after the master password), `generate` in
    `generate()` after the `--save` unlock. With the vault open the word
    (asked or `--own-word=WORD`) is checked with `verify_password`; the
    key file is loaded again for that (`key_file_for`, as `reconfirm`),
    since `unlock` drops it. A match is refused before anything is saved.
  - A plain `generate` has no vault open: the question now says "NOT your
    master password".
  - The screen (found by the second security review): the generator's `w` dialog says "NOT
    your master password", and a word is checked against it as a task
    (`Task::OwnWord`, "Checking the word…", `check_password` with the key
    file reloaded); a match is refused in the dialog (input cleared) and
    not used. An empty word still removes it, without a check. On the
    command line a refused word is zeroized, not just dropped
    (the code review).
  - Remaining risk (accepted by the security review): a word that is only a PART
    of the master password (`Justin` for `Justin2024!`) cannot be caught
    without knowing the password.
  Tests (tests/cli.rs): `an_own_word_that_is_the_master_password_is_refused`
  (`add --own-word`, `--own-word=PW`, `generate --save`, nothing saved;
  master password asked before the word; a normal word works) and the same
  with a key file (checked to fail when the key file is not reloaded);
  app/tests.rs `the_master_password_is_refused_as_your_own_word` (message
  in the dialog, not used, "save as login" saves a password without it).

- [x] **The update notification shows the CakePass logo** (branch
  `feature/notify-cakepass-icon`, from ADMIN `main` `76f627a`; asked for by
  the user with a screenshot of the blue "i"). `update::notify` passes
  `-i cakepass` to notify-send when the logo is installed in the hicolor
  theme (`$XDG_DATA_HOME`/`~/.local/share`, then `$XDG_DATA_DIRS` or
  `/usr/local/share:/usr/share`: scalable svg, 512, 256 or 32 px png, as
  the packages install them), else `dialog-information` as before (a `cargo
  install` has no logo). Test: `the_notification_uses_the_logo_only_when_it_is_installed`.
  Seen on this desktop (mako): the pink CakePass logo instead of the "i".

- [x] **Version 0.5.0** (branch `release/0.5.0`, from ADMIN `main`; asked
  for by the user). `Cargo.toml`/`Cargo.lock` 0.5.0; README "What's new in
  0.5" (2FA tab, sharing, own word, version on screen, the logo in the
  update notification, the 16a/16b fixes)
  and the version examples. No format change: still format 3, content
  schema 5, so 0.4 and 0.5 open each other's vaults. Every version shown on
  screen comes from `CARGO_PKG_VERSION`; the AUR `pkgver` is recomputed by
  `pkgver()` at build time. The git tag `v0.5.0` and the GitHub release
  follow after the merge.

- [x] **Live TOTP code in the details** (branch `feature/totp-live-in-details`,
  from ADMIN `main` `c2d3599`; the user: "the code changes every so often, it
  must update live; offline; stops when CakePass closes"). `t` used to show
  the code for `REVEAL_SECS` (10 s) and then "set (t shows it)" again, so in
  the All tab a code never reached the next period. Now `totp_shown` is only
  the item's name: the code (and the next code) is computed every frame from
  the clock, offline, and stays until the selection or tab changes, a dialog
  opens, or CakePass locks or quits. The loop already redraws at least every
  second (`wait_ms` ≤ 1 s). The 2FA tab was already live (checked in tmux on
  the installed 0.5.0: seconds count down, new codes after 30 s). Test:
  `the_totp_code_is_computed_shown_and_copied` (still live long after
  `REVEAL_SECS`, next code shown, only `t` copies, gone under a dialog, on
  another item and on locking).
  Known limitation (as asked by the user; raised by the code review): unlike
  `v` for a password (hidden again after `REVEAL_SECS`), a code shown with
  `t` stays on screen while its item stays selected, as on the 2FA tab.
  Someone looking at the screen sees a code that is valid for at most one
  period plus the next one; it still disappears under every dialog, on
  another item or tab, and on the (idle) lock.

- [x] **A login with only a 2FA code** (branch `feature/2fa-only-login`, from
  ADMIN `main` `cede637`; found while re-testing 2FA for the user: "+ New
  login" on the 2FA tab ended in "The password is empty", unlike an
  authenticator app). The form lets a login without a password be saved
  when it has (or keeps) a 2FA secret; removing the 2FA secret of a login
  without a password asks for one again. The edit form shows "(unchanged)"
  only for a field that holds something. CLI `add --totp`: an empty password
  in a terminal asks "No password: save it only for its 2FA code?" (default
  no = generate one, as before; without a terminal unchanged). `audit`
  leaves 2FA-only logins out (not "empty"). `c` says "This item has no
  password." and copies nothing; details and `get` show "-".
  Tests: app/tests.rs `a_login_with_only_a_2fa_code_like_an_authenticator_app`;
  tests/tui.rs `a_2fa_only_login_from_the_command_line` (pty: the question,
  `get`, `get --totp`, audit, export + import roundtrip); vault.rs
  `a_2fa_only_login_is_shared_and_imported_whole` (`share_subset` with the
  2FA secret + `merge`).
- [x] **`cargo audit`: the chrono warning** (branch `fix/audit-chrono-wasm-only`,
  found by testing). RUSTSEC-2026-0543 (chrono 0.4.45 unmaintained, a
  warning) made `cargo audit -D warnings` fail. chrono is only a wasm32
  dependency of zxcvbn 3.1.1 and not in the Linux build, so
  `.cargo/audit.toml` ignores that one ID (approved by the security review and
  the code review; a new chrono advisory has its own ID and still fails).
  `tests/packaging.rs` `chrono_is_not_in_the_linux_build` (`cargo tree
  --offline -i chrono` for x86_64 Linux must print nothing; checked to fail
  for a crate that is in the build). Look again when a zxcvbn without
  chrono is released or Cargo.lock changes.

- [x] **Scan a 2FA QR code from the screen** (branch `feature/2fa-scan-qr`, on
  `feature/2fa-only-login`; most sites first show only a QR code). `s` on the
  2FA tab: `src/cli/qr.rs` runs `slurp` (drag a box; Esc = cancelled),
  `grim -g GEOM -` (the picture into a `Zeroizing` buffer through a pipe) and
  `zbarimg --raw -q -` (reads it from stdin). No shell, no image code inside
  CakePass, nothing on disk or the clipboard, offline. Every program has a
  time limit (killed after) and an output limit (geometry 64 B, picture
  32 MiB, decoded text 4 KiB); the geometry must be digits, `,`, `x` and one
  space. Only the first `otpauth://totp/` line (at most 2 KiB, no control
  characters) gets through, checked again with `Totp::parse_new`; an
  `otpauth-migration://` export is refused whole; missing programs or no
  Wayland give "needs grim, slurp and zbar". Then the usual picker: the
  form opens with the 2FA secret filled in (hidden) and, for a new login,
  the issuer as name (`qr::suggested_name`: percent-decoded, no control or
  invisible characters, at most 40). The picker shows only algorithm,
  digits and period; a scanned link not used is wiped (picker Esc, lock).
  Tests: qr.rs `only_a_2fa_link_gets_through`, `a_selection_is_only_numbers`,
  `the_suggested_name_is_plain_text`, `the_programs_run_with_limits` (time
  limit, output limit, missing program), `zbarimg_reads_a_2fa_qr_code_from_a_pipe`
  (real qrencode + zbarimg, skipped when missing); app/tests.rs
  `scan_a_2fa_qr_code_from_the_screen` (new login named after the issuer
  without a password, existing item, too short, cancelled, missing tools).
  Seen for real: a QR code shown full screen with imv, read by the real
  grim and zbarimg (only slurp replaced by a script giving the area), saved
  as "QRTest" with the right code.
  Then ("make 2FA the best ever"): reading a QR screenshot from the
  clipboard was tried in `f50c81d` and taken out again after
  the security review: Omarchy's clipboard history stores every picture
  as a PNG file (`~/.local/state/omarchy/clipboard-images/`), so it would
  put the 2FA secret on disk, and an old screenshot could be read instead of
  the new QR code. Only the drag route remains; the README warns against
  screenshots of 2FA QR codes. (The test picture from that try was removed
  from the history.) The picker now shows the name in the code ("QR code
  read for \"Discord\"") so a wrong code shows. `valid_geometry` accepts
  negative X/Y (a monitor left of or above the main one; the code review).
  And the 2FA tab warns when the clock is not set automatically
  (`qr::clock_synced`: `timedatectl show -p NTPSynchronized`, local only):
  test `the_2fa_tab_warns_when_the_clock_is_not_set_automatically`.

- [x] **README: a 2FA code in CakePass is not a separate device** (branch
  `docs/2fa-same-device`, from ADMIN `main` `23740e6`; the security review, after
  the user asked whether CakePass beats Proton or Google). One paragraph in
  "Two-factor codes (TOTP)": the code and the password sit in the same
  vault, so for e-mail, GitHub, the bank and backups keep the code on a
  phone. Plus one sentence on what CakePass itself supports (6 to 8
  digits, SHA1/256/512, a period of 1 s to 1 h, as `totp.rs` checks), no claims about other apps (the code review).
  Docs only.

- [x] **2FA made easier** (branch `feature/2fa-easier`, from ADMIN `main`
  `2fe1c84`; the user: "make 2FA much clearer, it has to be really easy").
  UI text and flow only, no crypto or storage change:
  the empty 2FA tab shows the whole way in 3 numbered steps, also in an
  empty vault (it said "Your vault is empty" there before); after saving a
  new or changed 2FA secret the screen goes to the 2FA tab on that item, so
  its live code is right there, and the message says "Type this 2FA code on
  the website now (Enter copies it)."; after a QR scan an item without a
  code whose name equals the name in the code (case-insensitive) is chosen
  already, and the picker says what Enter will do. Tests:
  `the_2fa_steps_show_in_an_empty_vault_too`,
  `after_adding_a_2fa_code_its_live_code_is_shown_and_a_scan_finds_the_account`,
  updated `the_2fa_tab_without_codes_says_how_to_add_one`.
  After the code review: 4 steps (step 3 "Press Enter to choose
  the account, then Ctrl+S to save", the step the 3 steps skipped); a scan
  whose name is an item that already has a code says "'X' already has a 2FA
  code. Choose another account, or edit it with e to replace its code."
  instead of offering a new login that would fail on the duplicate name.

- [x] **Tests never read the real cache or home** (branch
  `fix/tests-own-cache`, from ADMIN `main` `f13d4d1`; testing saw
  `first_run_wizard_in_a_terminal_then_the_screen` fail, the code review
  found why). The pty and CLI harnesses set only `XDG_CONFIG_HOME`, so the
  program read `~/.cache/cakepass/update-status` of whoever ran the tests:
  a pending update notice ("News") covered the screen and caught the `s`.
  Now every harness that starts the program (`tests/tui.rs` `envs()` and
  its own `Cmd`, `tests/cli.rs` `cmd()` and the four direct `Command`s)
  sets `XDG_CACHE_HOME`, `HOME` (and `XDG_DATA_HOME` where it had
  `XDG_CONFIG_HOME`) to the test's temporary folder. Test
  `the_tests_never_see_the_update_notice_of_whoever_runs_them`: a foreign
  update-status shows "News" when pointed at, never through the harness,
  and the four variables lie in the temporary folder. Reproduced first:
  with `XDG_CACHE_HOME` at a folder with a foreign `remote=`, the wizard
  test failed on `f13d4d1` ("A new version of CakePass is available") and
  passes now. Tests only; the program is unchanged.

- [x] **2FA live: one key, `t`** (branch `feature/2fa-live-clearer`, from
  ADMIN `main` `7e2281d`; the user: "how to turn 2FA live on in the screen is
  far too unclear"). UI only. The details of every login/API key now have
  a "2FA code" row (was "TOTP", and only when set): "off · t turns it on"
  or "on · t shows it live", then the live code. `t` on an item without a
  code (was: "use cakepass edit --totp") scans the QR code for that item
  (`App::scan_for`, no account to choose) and opens its form with the
  secret filled in; Ctrl+S goes to its live code. Without the scan tools
  the form opens on the 2FA secret field to paste it. The footer on "All"
  shows "t 2FA"; the copy message says "2FA code". The test harness's
  scanner is now a stand-in by default, so no test can start the real
  slurp. Tests: `t_turns_2fa_on_for_an_item_without_a_code`, updated
  `the_totp_code_is_computed_shown_and_copied`. Seen for real: a login
  without a code, `t`, a QR code on screen read by the real grim and
  zbarimg (slurp replaced), Ctrl+S, the live code; back on All, `t` copies
  it (marked sensitive: not in Omarchy's clipboard history).
  After the code review: when the name in the scanned code is
  another one than the chosen item, the form says so in red ("This QR code
  is for 'Discord'; Ctrl+S saves it under 'Mail' (Esc cancels)."); only
  missing tools or Wayland (`qr::tools_missing`) open the form to paste,
  any other scan error (QR code missed) is only said, `t` tries again; `t`
  scans only for logins and API keys (where the "2FA code" row shows), on
  other items it says "press e and paste it in 2FA secret". Seen for real:
  the red line for a Discord QR code on "Mail", and "No QR code found"
  without a form when the QR code was not on screen.

- [x] **Make the screen your own, step 1: colors and tab names** (branch
  `feature/customize-ui`, from ADMIN `main` `153e858`; the user: "people
  must be able to change everything in the settings: colors, edit tabs,
  delete Notes or rename it to Clients"). Settings got a **Colors** row
  (← →: pink, blue, green, purple, orange, red, teal; `config::Colors`,
  `colors=` in the settings file, no line while pink) and the **Tabs** row
  got `r`: rename the chosen tab (`PromptPurpose::RenameTab`,
  `tab_names=note:Clients`; `config::parse_tab_name`: 1 to 16 characters,
  no control or invisible characters and none of `,` `:` `=`, so the file
  reads back the same; empty or the usual name removes it). Hiding a tab
  ("delete Notes") already existed on that row; its help line now says
  so. The colors: `Theme` maps CakePass's three pinks (211, 205, 175) to the
  three shades of the chosen accent when drawing (`theme::shades`); error
  red, success green and the gray stay; the whole screen is redrawn when
  the accent changes (`Terminal::set_accent`), and the accent of the
  settings file is used from the first frame. Only the screen mode changes:
  items keep their type, the command line says "note". Tests: config
  `colors_and_tab_names_read_back`, `bad_colors_and_tab_names_are_ignored`;
  theme `the_accent_color_replaces_the_pinks_only`; app/tests.rs
  `rename_a_tab_and_choose_the_colors_in_the_settings`; settings-row
  counts updated in five tests (one row more). Seen for real: Notes renamed
  to Clients in the tab bar, `colors=blue` drawn with only 117/33/74 (no
  pink left), the file reads back.
  After the review: a tab name that another tab has (its usual or own
  name, any case) is refused ("Another tab is already called …"), and in
  the screen a name may take at most 16 columns (wide characters count
  double), so 16 CJK characters are refused there. Errors already start
  with ✖ (`x` without UTF-8), so a red accent does not hide them.
  Next steps (to plan): own tabs (e.g. a tab per tag: "Clients" = every
  item tagged client), the order of the tabs, the order of the fields.

- [x] **Own tabs, and the 2FA tab can be hidden** (branch
  `feature/own-tabs`, on `fix/tab-names-unique`; the user: "add tab, make
  your own tab, and put 2FA in between so people can turn it off or on").
  `Tab::Own(i)`: an own tab lists the items with a tag of its name (any
  case; tags are stored next to each item already, nothing new in the
  vault), `own_tabs=Klanten,Werk` in the settings file (`parse_own_tabs`:
  names as `parse_tab_name`, no repeats, at most 6). The tab bar is now
  `App::tabs()` (All, the types, own tabs, 2FA last) and ← → go through it
  (`Tab::step` and `Tab::shows` became `App::next_tab`/`App::tab_shows`).
  Settings → Tabs lists the types, own tabs, 2FA and "+ New": Enter on
  "+ New" (or `n`) asks a name (refused: the name of another tab, too
  long, `,` `:` `=`), `d` deletes an own tab (items and tags stay), Enter
  on 2FA hides or shows it (`two_factor_tab=off`). Without the 2FA tab a
  newly saved code stays on the current tab, live in the details, and the
  message says "t copies it". A new item made on an own tab gets its tag.
  The row uses one space between the tabs when two do not fit, and shows
  one tab at a time (‹ ›) when even that does not fit. Tests: config
  `own_tabs_and_the_2fa_tab_read_back`; app/tests.rs
  `own_tabs_and_hiding_the_2fa_tab`,
  `without_the_2fa_tab_a_new_code_shows_in_the_details`; three settings
  tests updated (the row has 2FA and "+ New" now). Seen for real: "+ New"
  → Klanten, 2FA hidden, a login made on the Klanten tab got the tag, the
  file has `own_tabs=Klanten` and `two_factor_tab=off`.
  README (the security review): tab names and tags are not encrypted, so no
  secrets in them (whoever publishes their dotfiles publishes the names).

- [x] **0.5.0 holds everything up to now** (the user: "no version 0.6, this
  is still 0.5"). The release is made from ADMIN `main` `fc45c0b` instead of
  `153e858`: README "What's new in 0.5" lists the 2FA steps, `t`, the QR
  scan, 2FA-only logins, the clock warning and the settings for colors, tab
  names, own tabs and hiding the 2FA tab. The vault format is unchanged
  (0.4 and 0.5 still open each other's vaults); 0.4 ignores the new lines
  in the settings file.

- [x] **0.5.0 to the public repository** (the user: "release it to the
  original GitHub of CakePass, no API keys or my vault, version 0.5, README
  with what is new and everything it can do"). Branch
  `release/0.5.0-public` from ADMIN `main` `ef076ad`; public `main`
  (`b230e59`, 0.4.0) is an ancestor, so nothing there is lost. The README's
  "What you get" now lists 2FA like an authenticator app, sharing, the
  generator and making the screen your own. Checked before pushing: no
  secret patterns in any commit since `b230e59`, no vault, key, backup or
  share file in the tree, only the fake test secrets of the tests.

- [x] **`cargo audit --deny warnings` is clean again: `pin-project-lite`
  0.2.17 was yanked** (branch `fix/audit-pin-project-lite`, from public
  `main` `dcc40a3`; raised by the code review while the Windows work
  started, because the new CI runs `cargo audit`). `cargo update -p
  pin-project-lite --precise 0.2.19`; the crate is only pulled in by the
  wasm side of `js-sys` (`zxcvbn`/`chrono`), so no Linux or Windows build
  changes. Checked: `cargo audit --deny warnings` clean, `cargo clippy
  --locked --all-targets` clean, and `cargo test --locked` green apart
  from one test that checks real free memory
  (`the_shell_reconfirms_with_the_key_file`): under parallel load on this
  desktop it saw 304 MiB free instead of the needed 342 and refused the
  level; alone it passed 5 times out of 5. Not caused by the lockfile.

- [x] **The first CI: GitHub Actions** (branch `feature/github-actions-ci`,
  stacked on `fix/audit-pin-project-lite`; from public `main` `dcc40a3`).
  `.github/workflows/ci.yml`:
  - `linux` and `windows` run `cargo fmt --check`, `cargo clippy --locked
    --all-targets -- -D warnings` and `cargo test --locked --all-targets`.
    The Windows job is staged: it is skipped until the crate builds for
    Windows, then switch it on with the repository variable
    `WINDOWS_CI=true` (once W1 lands); `main` is not red in the meantime.
  - `audit` runs `cargo audit --deny warnings` (this needs the
    pin-project-lite 0.2.19 update above).
  - `release` runs on a `v*` tag only, and only when the tagged commit is
    on `main`; it builds `cakepass.exe` on `windows-latest` and attaches
    `cakepass-x86_64-pc-windows-msvc.exe` plus `SHA256SUMS` to the GitHub
    release (created if it does not exist). install.ps1 downloads those
    two from `releases/download/<tag>/`.
  - Actions are pinned by commit SHA (`actions/checkout` `fbc6f39`,
    v5.1.0); default `contents: read` with write only in `release`; no
    `pull_request_target`; every cargo command uses `--locked`.
  Checked: the exact steps run locally on this branch (`fmt`, `clippy`,
  373 tests, `cargo audit --deny warnings` clean); the first real run is
  the PR's own workflow. The SSH signature over `SHA256SUMS` that
  security-opus asked for stays a manual step after the release job
  uploads it, because the CI holds no signing key.

## Still to do

- [x] **Step 16b: pre-update copies follow a re-key** (branch
  `fix/16b-rekey-pre-update-copies`, from `fix/16a-import-escape-codes`;
  finding 2 of the security audit, medium). After `passwd` or
  `security`, the `vault.enc.pre-update-<time>` copies made by
  `cakepass --update` still opened with the OLD password or key file.
  - `UnlockedVault::rekey` now returns a `CopiesReport`: after the vault
    (and `.bak`) is safely re-keyed, `rekey_update_copies` re-encrypts
    every copy whose header has exactly the old key's salt, Argon2 settings
    and key-file flag (`format::written_with`). It is decrypted with the
    old key without Argon2 (`format::open_with_key`, same checks as
    `open`; a damaged copy is an error, not "another key"), every
    `*_sealed` field is re-sealed with the new item key and NOTHING else in
    the JSON changes (`vault::reseal_json`: schema, unknown fields, the old
    contents stay), and it is written in its own file layout where that can
    say what the key needs (`format::seal_like`: a version 2 copy stays
    version 2 so cakepass 0.3 can still open it; a key file forces 3), with
    `write_atomic` (0600) under the vault's write lock.
  - Copies of a still older key are reported, not touched (`stale`); a
    copy that fails is reported with the reason (`failed`) and nothing is
    rolled back. Already under the new key = skipped (idempotent).
  - Which files: `update_copies` (shared with `backup_before_update`):
    regular files named exactly `<vault>.pre-update-<digits>`; no
    temporary files, other endings, `+5`, symlinks or folders.
  - CLI (`report_copies`): says how many were re-encrypted, warns about
    failures, lists older copies and in a terminal asks "Overwrite and
    delete them now? [y/N]" (`import::overwrite_and_remove`). The screen:
    the same facts in the "Master password changed" / "Security level
    changed" dialog (warning style when something is left), no deleting.
  - Texts now promise only what is true: "Exports and copies you made
    yourself" keep their own password; the README says so, and names the
    remaining risk (a crash between the vault and the copies).
  Tests: storage.rs `rekeying_also_rekeys_the_pre_update_copies_keeping_their_contents`
  (old password opens nothing, new one opens the OLD contents, 0600,
  look-alike names untouched, idempotent, older copy listed and unchanged,
  damaged copy = failed), `a_new_key_file_also_locks_the_old_one_out_of_the_copies`,
  `a_copy_keeps_its_old_layout_and_schema_when_re_keyed` (version 2 and an
  unknown JSON field survive); tests/tui.rs
  `passwd_rekeys_the_pre_update_copies_and_offers_to_delete_older_ones`
  (piped: listed, not deleted; in a pseudo-terminal: yes deletes it); the
  screen's `change_the_master_password` checks the copy and the dialog.
  After review (code review, security review): `backup_before_update`
  takes the write lock (a copy is never made half-way through a save or
  while a re-key converts the copies); `seal_like` writes a version 1 copy
  in the current layout (version 1 used the master key itself for the
  file), version 2 stays 2 unless a key file needs 3; in `report_copies`
  Ctrl+C or a read error at "Overwrite and delete them now?" counts as no
  and the remaining messages still follow. Tests:
  `a_version_1_copy_is_re_keyed_into_the_current_layout`,
  `a_version_2_copy_given_a_key_file_moves_to_the_current_layout`.

- [x] **Pushed `main` to GitHub** (now at `f91117e`). HTTPS with a GitHub
  account password no longer works (GitHub rejects it: use a token or
  SSH); an SSH key for this account already existed on this machine and
  wasn't wired up, so `origin` on both this checkout and `~/cakepass`
  (the one `cakepass --update` uses) was switched to
  `git@github.com:Justcakenl/Password-Manager.git`. `install.sh` and the
  `cakepass-git` AUR package now actually build what they describe.
- [ ] **Run `cakepass update --yes` to update the real installed
  package** (needs the maintainer's sudo password at the terminal, which
  no agent session can supply — this is the one remaining step for the
  machine this was developed on to actually run the new version).
- [ ] **Minor test-coverage gap (not a functional bug)**: no installer
  test proves `--yes` suppresses the shortcut question specifically when
  a real terminal is present (the existing `--yes` test runs without a
  terminal, where the question can't appear regardless of `--yes`).
  Reading `install.sh` directly confirms the actual logic is correct
  (`$YES` is checked before asking); only the test coverage for that one
  combination is missing. Add a terminal test with `--yes --no-setup`
  and a typed `n` that expects no question and the file kept.
- [ ] **Leftover branch on GitHub**: an old docs branch from before 0.4
  (one commit, "Docs: repository is public, remove private-repo
  instructions", not merged into `main`). Harmless, just needs a
  decision: merge it or delete the remote branch.
- [ ] **Publish `cakepass-git` on the AUR** (`main` is pushed, so the
  package already builds the real thing; this step is only about making
  it visible on the AUR itself, whenever you want that):
  1. An AUR account with your SSH public key, then
     `git clone ssh://aur@aur.archlinux.org/cakepass-git.git`, copy
     `PKGBUILD` and `.SRCINFO` into it (only those two), commit and push.
  2. After every later change to `packaging/aur/PKGBUILD`: regenerate
     `.SRCINFO` (`cargo test` fails until you do) and push both to the AUR
     again. A new commit on `main` alone needs no AUR push: `--devel`
     helpers rebuild from git.
- [ ] Check the "Testing on Arch" list below on your own computer.
- [ ] GitHub repository description still says "Beta-test"; change it in the
  repository settings.
- [ ] Ideas for later: see the README, "For later".
- [ ] **Before the first public release**: give unknown `Kind` values a
  permissive deserializer plus a clear error message ("this vault uses an
  item type this version doesn't know: '…'") instead of the generic
  "damaged vault" message. Not a blocker for merging step 12/13 (nothing
  has shipped yet, so no real vault can hit this today) — the second security review's step
  13 review recommended filing it as a pre-release item specifically, not
  a merge gate.
- [x] **App icon / desktop integration**: done on `feature/tabs-and-icon`
  (see "Done" above). Only the `cakepass-app-icon*` files were used (there
  is no `cakepass-app-icon-1024.png`; the 1024 px file in that folder is
  the `cakepass-icon` variant). The branding logo in
  `docs/cakepass-logo.png` was left as it is, as asked for this round.
  The original scope note: Assets
  already exist in the maintainer's logo folder: SVG sources
  (`cakepass-logo*.svg`, `cakepass-icon*.svg`, dark and monochrome
  variants) and rasterized app icons at 32/256/512/1024 px
  (`cakepass-app-icon-{32,256,512,1024}.png`), distinct from the
  branding logo already used in `docs/cakepass-logo.png`/README. Scope
  for whoever picks this up: add a `.desktop` file (`Exec=cakepass`,
  `Terminal=true`, `Icon=cakepass`) and install the app-icon PNGs into the
  XDG hicolor icon theme paths via `packaging/arch/PKGBUILD`, so CakePass
  gets a proper icon in application launchers; check whether the existing
  `docs/cakepass-logo.png` should be swapped for one of the new logo
  variants while in there. This is packaging/asset work, not a numbered
  "Step" with tests.
- [ ] **Decide whether/when to merge `feature/card-totp-sshkey` into `main`.**
  It is finished, reviewed and tested (see "Checks" below for step 12) but
  deliberately left unmerged until the maintainer says so. Same decision
  will apply to `feature/identity-favorites-audit` once step 13 clears
  review and test.
- [ ] **Step 14 is implemented on `feature/tabs-and-icon`** (see "Done"
  above), branched from `feature/identity-favorites-audit`, and waits for
  the independent review and test pass. The agreed scope was:
  - **Editable TUI tabs**: the screen mode's tab bar (All/Logins/API
    keys/Notes/Cards/SSH/IDs — 7 already, and counts had to be narrowed to
    fit 80 columns for step 13) should be user-configurable: let someone
    hide a tab they don't use (e.g. the API tab) rather than always
    showing all of them. Hiding a tab does not hide its items — they stay
    visible under "All" and in `list`/`search`; it only removes that one
    filtered view. Suggested design: a setting (same settings file as
    `clip-time`/`lock-timeout`), e.g. `hidden_tabs` as a comma list of
    kind names, defaulting to empty (nothing hidden); a CLI command to
    toggle it (`cakepass config set hide-tab api` / `show-tab api`) and/or
    a row in the screen's own settings page (`s`) to tick/untick each
    kind, consistent with how animation and auto-lock are already toggled
    there. "All" itself should probably stay un-hideable. Work out the
    exact design the same way `Card`/`Identity` were designed (check for
    reuse before adding anything new) once this is picked up — this is a
    scope note, not a finished spec.
- [ ] **Step 13 is implemented on `feature/identity-favorites-audit`** (see
  "Done" above), branched from `feature/card-totp-sshkey`, and waits for the
  independent review and test pass. The agreed scope was:
  - **Password health check**: an offline report of weak (reuse the
    existing `zxcvbn` dependency), reused (compare decrypted secrets across
    items, same technique `Vault::merge`'s duplicate detection already
    uses) and old/stale (based on `modified()`, already stored) passwords.
    No new dependency, no network use.
  - **`Kind::Identity`**: personal documents — passport/ID number, bank
    account (IBAN), membership numbers. Design the field mapping the same
    way `Card`/`SshKey` were designed (reuse the generic sealed fields
    where the meaning transfers; add new sealed fields only where it
    genuinely doesn't, exactly like `expiry_sealed`/`cvv_sealed` were
    added for `Card`) before implementing.
  - **Polish bundle** (all agreed, low effort, no architecture change):
    favorites/pinning on an item, a configurable clipboard-clear time
    (`--clip-time` / a setting, replacing the hard-coded 20 s), a man page
    (`clap_mangen`).
  - **Explicitly not now**: hardware key (FIDO2/YubiKey `hmac-secret`) —
    agreed to revisit after the above; it touches `crypto.rs`'s key
    derivation itself and needs a new HID dependency, unlike the
    additions above.
  - **Process used for step 12, repeat for step 13**: a coder profile
    implements on a feature branch and runs `cargo test` +
    `cargo clippy --all-targets -- -D warnings` + `cargo fmt --check`
    itself before handing off; an independent reviewer profile (different
    model family than the coder) reviews the diff and re-runs the same
    checks; an independent tester profile builds it and drives the CLI by
    hand against a throwaway vault. Step 12 caught one real bug this way
    (a private key displayed with corrupting indentation) that neither the
    coder's own tests nor a first pass of review had caught — repeat the
    same split for step 13 rather than skipping the independent passes.

## Decisions made

See `docs/DESIGN.md` for the explanation. In short:

- Program name `cakepass`, brand CakePass; vault in `~/.local/share/cakepass/vault.enc` (XDG).
- Argon2id m=64 MiB, t=3, p=4 (configurable, minimum 8 MiB), 32-byte salt;
  unlocking takes about 0.2 s with these settings.
- XChaCha20-Poly1305 with a new nonce on every save; a second layer per field.
- Auto-lock: every single command asks for the master password again (no
  background service holds the key). `cakepass shell` locks after the configured
  idle time (default 5 minutes), also in the middle of a question.
- Without a clipboard tool `get` gives an error instead of printing the
  password; showing it is only possible with `--show`.
- Master and export passwords must reach zxcvbn score ≥ 3. Item passwords may be
  chosen freely (sites have their own rules); empty = generate.
- Item names are unique (case-insensitive). On import, a clash gets a
  sequence number ("GitHub (2)"); identical items are skipped.
- Vault files that are symlinks are refused.
- `rust-version` is 1.88 because older versions of the `time` crate have a known
  vulnerability (RUSTSEC-2026-0009).
- The PKGBUILD lives in `packaging/arch/` because makepkg makes its own `src/`
  folder, which would clash with the Rust source.
- The one-line installer for a **private** repository needs a GitHub login
  (`gh api …` or `curl` with `gh auth token`); a plain raw.githubusercontent.com
  link only works if the repository or the script is public.
- Updates are never installed unattended: the daily check only notifies (see
  the README for why).
- EFF diceware word list in `assets/` (checked against two independent sources;
  sha256 `addd3553…996b903e`).
- The screen mode uses no TUI library (no ratatui/crossterm/ncurses): `libc` +
  ANSI escape codes, so there is no new dependency and every byte with a secret
  goes through our own wiped buffers. The line mode stays as `cakepass shell`.
- Lock in the screen mode = wipe the key and close (like `exit` in the line
  mode), not "back to the login screen".
- Tests shorten the idle lock with `CAKEPASS_TEST_LOCK_SECS`; only debug builds
  read it (the release build ignores it), and it can only make the time shorter.
- Security levels instead of numbers: Standard 64 MiB, High 256 MiB (default),
  Maximum 1 GiB; t=3, p=4. Argon2 may use at most 75 % of the free memory.
  Tests pretend to have little memory with `CAKEPASS_TEST_MEM_AVAILABLE_KIB`
  (debug builds only).
- Key file = Argon2id's secret input (pepper from BLAKE2b-256 with a label);
  format 3 records "key file required" in the authenticated header. No key-file
  fingerprint: a wrong key file and a wrong password are indistinguishable.
- `cakepass security --new-keyfile PATH` (not `--keyfile`): `--keyfile` is the
  global option for the *current* key file, and clap cannot have both.
- Only the key file's path is stored (settings); the key file and its pepper
  are read again whenever needed and wiped after each Argon2 run.
- A format 2 vault is not rewritten just because it was read; it becomes
  format 3 on its next save.
- The free memory needed is shown honestly with the 75 % rule (High needs
  ~342 MiB free, Maximum ~1.4 GB), not as the bare Argon2 size.
- Step 12: a card and an SSH key reuse the generic fields (cardholder =
  username, card number / private key = the password field, host = URL), so
  `secret()`, copying and `--show` need no per-type code. Every item has all
  ten encrypted fields (unused ones hold an encrypted empty string): one shape
  for validate/re-seal/merge. `merge()` compares all decrypted fields in
  constant time instead of a fixed tuple, so a future field cannot be
  forgotten there.
- TOTP is a field, not a type, and any type may carry one. The secret is
  stored as given (base32 or the `otpauth://` link, so its digits, period and
  algorithm are kept) and parsed when it is stored, so a typo is refused at
  once instead of when you need a code. Only `otpauth://totp` is accepted:
  `hotp` (a counter that must be saved after every use) and Steam Guard
  (another alphabet) would be silently wrong codes.
- The new CLI options (`--totp`, `--cvv`, `--key-passphrase`, `--public-key`,
  `--expiry`) are flags that ask in a prompt; none takes a value (a test checks
  this for every one of them). `edit --key-passphrase` and not `--passphrase`:
  `--passphrase` already exists on `edit` through the generator options (it
  makes a diceware passphrase for a new password).
- A card number, CVV, TOTP secret and key passphrase are asked once, not
  twice: they are copied from somewhere, not invented, and the TOTP secret is
  validated. Card numbers are free text like a password (no Luhn check):
  spaces, dashes and test numbers are the user's business.
- Card numbers, CVVs and private keys are not searchable (like passwords);
  the cardholder name and the host are (like the username and URL).
- The screen mode keeps the generator (Ctrl+G) for logins and API keys only;
  a card number or private key cannot be generated.
- A TOTP code is computed for every frame from the decrypted secret and wiped
  right after; only the item's name and a deadline are kept to know what to
  show. Copying a code does not reveal the password.
- CSV import: an unusable TOTP value drops only the TOTP secret (with a
  warning that counts them), never the item. The ambiguous headers `otp` and
  `2fa` are not read as TOTP columns.
- Step 13: the identity number is typed in a **hidden** prompt, like a card
  number. It is the item's main secret (dots in `get` and the screen,
  copied by default), so showing it while typing would put it in the
  terminal's scrollback, which everything else avoids. A typo is caught with
  `get --show`, as for cards.
- One `identity` type for passports, ID cards, licences, bank accounts and
  memberships, with no new encrypted field (the expiry field of cards is
  reused). It may carry a TOTP secret like every type since step 12; that is
  not blocked (blocking it would be the only exception of its kind).
- The audit's "stale" threshold is 365 days by default (`--older-than`,
  1 to 36 500). It uses the item's modification date, which every edit
  changes (also of the notes or tags); the vault does not record when the
  password itself changed. An unknown date (0) counts as stale. An item
  without a password is reported only as "empty". Pinning a favorite does
  not change the date, so it cannot hide a stale password.
- The audit always exits with 0 (a report, as asked). It shows names only;
  not even the zxcvbn advice, which can describe the password ("this is a
  top-10 common password").
- Clipboard time bounds: 5 to 300 seconds. Below 5 s there is no time to
  paste; above 5 minutes a secret sits on the clipboard longer than the
  default auto-lock. `config set clip-time` refuses values outside the
  range with a clear message; a bad value in the settings file falls back to
  20 s, and the helper clamps whatever it is given. It is a setting only,
  not also a per-command `--clip-time` option (the setting covers `get`,
  `generate`, the line mode and the screen alike, and a flag on every copy
  command would be more surface for little gain).
- Favorites come first in the screen's list (a stable sort, trivial); the
  `list` command keeps its plain name order (scripts may rely on it) and has
  `--favorites` instead. Favorites are not part of duplicate detection on
  import: a pinned copy of an item is still the same item.
- `f` in the screen's list is now a shortcut, so typing `f` no longer starts
  a search with that letter (a capital F still does).
- Step 14: hidden tabs are one `hidden-tabs` setting holding the whole list
  (like every other setting: one key, one line), not a `hide-tab` /
  `show-tab` pair. Toggling one type at a time is what the Tabs row in the
  screen is for; on the command line `config` shows the current list, so
  setting the whole list is just as easy and keeps `config set` uniform.
- "All" in the list is refused with a message rather than ignored, so a
  command never silently does less than it was asked to. In the settings
  file (which is forgiving everywhere) any bad value means "nothing hidden".
- The Tabs row sits right after Auto-lock (with the other preferences,
  before the master password and security level), so those two rows moved
  down by one.
- Step 15: the 2FA tab is a view, not a type, so it is not in
  `hidden-tabs` and is always shown (like All); an empty one explains how
  to add a code. It is last in the bar so ← from All reaches it in one
  key and the order of the type tabs does not change.
- On the 2FA tab the codes of all visible rows are shown at once, as in
  every authenticator app: that is the point of the tab. A code is valid
  for at most one period and is useless without the password, unlike the
  password itself, which stays dots until revealed. Under a dialog the
  codes are dots, like every other revealed secret.
- Enter and `c` copy the code on the 2FA tab (the thing you came for);
  `v` still shows the password there.
- The 2FA secret is a form field (not a separate dialog) so adding and
  editing work the same way for it as for every other field, and the
  "add a code" picker only has to choose the item. The picker lists names
  only, never a decrypted field.
- `Totp::parse` accepts very short base32 text ("line one" = 4 bytes), so
  text typed into the wrong field could pass as a secret. Agreed with the
  security and code review: a strict `Totp::parse_new` for secrets entered
  now (the screen's form, `add/edit --totp`) refuses fewer than 10 bytes
  (80 bits, 16 characters; RFC 4226 asks 128, but the site chooses and 80
  is the least seen in practice), with a message that gives only lengths.
  Reading, computing codes, merging and CSV import keep the lenient
  `parse`, so secrets already stored or imported go on working.

## Checks (latest step)

| Check | Result |
|---|---|
| `cargo test` (step 17) | 335 passed (126 library, 95 CLI/screen unit, 65 CLI integration, 15 screen and line mode in a pseudo-terminal, 12 update, 17 installer, 5 packaging) |
| `cargo test` (step 16b) | 333 passed (126 library, 94 CLI/screen unit, 64 CLI integration, 15 screen and line mode in a pseudo-terminal, 12 update, 17 installer, 5 packaging) |
| `cargo test` (step 16a) | 329 passed (123 library, 94 CLI/screen unit, 64 CLI integration, 14 screen and line mode in a pseudo-terminal, 12 update, 17 installer, 5 packaging) |
| `cargo test` (step 15) | 327 passed (122 library, 94 CLI/screen unit, 63 CLI integration, 14 screen and line mode in a pseudo-terminal, 12 update, 17 installer, 5 packaging) |
| Setting up 2FA in a real terminal (step 15, tmux, throwaway vault) | 2FA tab → `a` → typed "disc" → Enter → Discord's edit form on the 2FA secret → typed a test secret → Ctrl+S: "Item 'Discord' updated. Its 2FA code is in the 2FA tab." and its code in the list; at 80×24 and 60×16 |
| 2FA tab in a real terminal (step 15, debug build in tmux, throwaway vault from a CSV with RFC test seeds) | at 100×28, 80×24 and 60×16: 6- and 8-digit codes with seconds left, next code in the details, Enter copies ("The TOTP code copied (wl-copy)"); all eight tabs with counts at 80 columns |
| Known-answer tests (step 12) | TOTP: RFC 6238 Appendix B (SHA-1, SHA-256, SHA-512, all six times) and RFC 4226 Appendix D; base32: RFC 4648 section 10; cross-checked with an independent Python implementation (`hmac`/`hashlib`/`base64`) |
| Known-answer tests (step 11) | Argon2id with a secret: vectors from the reference C implementation (libargon2 via argon2-cffi; the harness reproduces RFC 9106 first); key-file pepper: vectors from Python's `hashlib.blake2b(digest_size=32)` |
| Unlock times (release, 4-core 2.1 GHz Xeon VM, step 11) | Standard ≈ 0.18–0.21 s, High ≈ 0.8–0.9 s, Maximum ≈ 3.6–3.8 s (first run once 5.9 s); wiping Argon2's freed memory is ~5–10 % of that |
| Memory scan with a key-file vault (release, step 11) | idle and unlocked, line mode and screen mode, also after re-keying and measuring levels: master password (UTF-8/UTF-32), key file (64 bytes or any 16-byte window) and pepper (32 bytes or any 16-byte window) 0 times; a control (an item name) is found. Memory back to ~8.9 MB after a 256 MiB Argon2 run; no large mapping left. The same scan with the stack scrub and the `blake2` `zeroize` feature both switched off also found 0, so these two are defense in depth |
| First-run wizard in a real pseudo-terminal (step 11) | level typo corrected, passphrase retyped wrong then right, screen + scrollback cleared, key file created, screen mode opened, key file found for a re-check |
| Screen mode in a real pseudo-terminal | every screen at 80×24, 100×30, 70×30 and 60×16, in UTF-8, ASCII and `NO_COLOR`; add/edit/delete/search/paste/reveal/generator/settings, resize, too small, Ctrl+C, SIGTERM, auto-lock, `--no-tui`, `TERM=dumb` |
| Memory scan of the screen mode (release build) | after revealing, hiding, editing and leaving: username, e-mail, URL, password, API key, notes 0 times as readable text; password/key/notes also 0 times in the screen buffer; only the cells of the item on screen hold its username/e-mail/URL |
| Generator menu in a real pseudo-terminal (step 9) | regenerate, edit (own password), view, save, quit; `generate --save`, `add --generate`, `edit --generate` all driven and checked |
| `cargo clippy --all-targets -- -D warnings` | no warnings |
| `cargo audit` | no vulnerabilities |
| `cargo build --release --locked` | succeeded |
| Setup wizard in a real pseudo-terminal | answers visible, passwords hidden, settings and vault created |
| Installer | tested end to end with a fake GitHub and fake `pacman`/`sudo`/`makepkg`/`cakepass` (piped like `curl \| bash`, truncated download, re-run, local changes, failed build, uninstall, the desktop-shortcut question answered in a real terminal); `shellcheck` 0.10.0: no findings |
| Package build (step 14, Arch, real `makepkg --nocheck` into a scratch folder) | `makepkg --printsrcinfo` and the build succeed; the package holds `usr/share/applications/cakepass.desktop`, `usr/share/icons/hicolor/{32x32,256x256,512x512}/apps/cakepass.png` and `scalable/apps/cakepass.svg` (all 0644, identical to `assets/icons/`), depends on `hicolor-icon-theme`; `desktop-file-validate` passes (one hint: `Security` could also be listed with `System`). Not installed with pacman |
| AUR package `cakepass-git` (real `makepkg` against a `file://` bare clone of this repo, the PKGBUILD changed only in its URL) | `makepkg --printsrcinfo` OK; full build with `check()`: all 8 test groups passed, package `cakepass-git-0.4.0.r19.0650bc8-1`; after a throwaway commit, `--nocheck`: "Updated version: cakepass-git 0.4.0.r20.98a672d-1", binary reports `commit 98a672d89ff4`; the package holds the same files as the local one minus `source-dir` and the update timer, licence under `licenses/cakepass-git/`. Not yet built from the real GitHub URL (needs `main` pushed) |

### Tested in a clean Arch Linux container (earlier step, as a normal user)

- [x] `makepkg --printsrcinfo` reads the PKGBUILD without errors
- [x] Default path `~/.local/share/cakepass/vault.enc`; directory 700, file 600
- [x] `XDG_DATA_HOME=/tmp/xdg` → `/tmp/xdg/cakepass/vault.enc`; relative path ignored
- [x] `ulimit -l` = 8192 KiB, `cakepass info` → "mlock works: yes"
- [x] Core dump limit 0; `/proc/<pid>/mem` unreadable for the same user

## Testing on Arch

Could NOT be tested in the cloud environment. Do this yourself and tick:

### The 2FA tab – new in step 15

- [ ] `cakepass`, then ←: the 2FA tab lists your items with a TOTP secret,
      each code the same as in your phone's authenticator app, counting down
- [ ] Enter on a row: "The TOTP code copied"; paste it on the site's login
      page and it is accepted; the clipboard is empty after the clip time
- [ ] `?` (help) on the 2FA tab: the codes behind it turn into dots
- [ ] **Set up 2FA in the screen** for a real account: on the site turn on
      an authenticator app, copy the secret under the QR code; in CakePass
      ← (2FA tab), `a`, choose the account, paste, Ctrl+S; type the code
      on the site to finish. It is accepted
- [ ] `e` on that item: the 2FA secret says "(unchanged)"; a typo there
      gives "Not a valid 2FA secret" and nothing is saved

### Screen tabs, desktop entry and icon – new in step 14

- [ ] After `makepkg -si`: CakePass shows up in your application launcher
      (e.g. Walker on Omarchy) with the pink cake-padlock icon, and opens in
      a terminal
- [ ] In the screen, `s`, the Tabs row: hide API keys with → and Enter;
      back in the list the tab is gone, ← → skip it, and your API keys are
      still under All
- [ ] `cakepass config` shows `hidden-tabs: api`; `cakepass list` still
      lists your API keys; `cakepass config set hidden-tabs none` brings the
      tab back

### Identities, favorites, audit, clipboard time – new in step 13

- [ ] `cakepass audit` on your real vault: the names it lists make sense
      (weak, reused, stale), and nothing secret appears on screen
- [ ] `cakepass config set clip-time 45`, then `cakepass get <item>`: the
      message says 45 seconds, and the clipboard is empty after 45 s (not 20)
- [ ] In the screen: `f` puts a ★ before an item and moves it to the top;
      `cakepass list --favorites` shows it; `f` again unpins it
- [ ] `cakepass add Passport --type identity`; the IDs tab shows it, the
      number is dots until Enter
- [ ] After `makepkg -si`: `man cakepass` opens the manual page

### Cards, SSH keys and TOTP – new in step 12

- [ ] Your existing vault opens after the update and everything is still there
      (it is upgraded to content schema 5 on the next save)
- [ ] **TOTP against your phone**: add the TOTP secret of a real account
      (`cakepass edit <site> --totp`; most sites show the secret under the QR
      code, "can't scan it?"). `cakepass get <site> --totp` shows the same code
      as your authenticator app, and logging in with it works
- [ ] In the screen: `t` on that item shows the code and the seconds left,
      Ctrl+Shift+V pastes it, and after 20 s the clipboard is empty
- [ ] **SSH key**: paste a real (test) private key in the screen form
      (`a` → Type: SSH key → Private key, Ctrl+Shift+V); `cakepass get <name>
      --show` prints it exactly, `cakepass get <name>` copies it (paste it into
      a file and `ssh-keygen -y -f` on that file works), and `--copy-public`
      copies the public key
- [ ] **Card**: add one in the screen; number and CVV are dots until Enter;
      `cakepass list` and the list in the screen show the cardholder, never the
      number
- [ ] Import a Bitwarden CSV export that has 2FA codes: the codes work, and a
      Steam account (if you have one) gives the "WITHOUT their TOTP secret"
      warning

### Security levels and key files – new in step 11

- [ ] `cakepass security` on your real vault: it shows `standard` (vaults made
      before 0.4) and the unlock time measured on your laptop. Note the times of
      the three levels: `cakepass security --level high`, then `cakepass security`
      again; the same for `maximum`, then go back to the level you want
- [ ] Unlocking at each level feels like the measured time (`time cakepass list`)
- [ ] A big level on a busy laptop: open many browser tabs, then run
      `cakepass security --level maximum` → either it works, or a clear
      "needs about … MiB of free memory" message (never a crash or a frozen system)
- [ ] **Key file on a USB stick**: plug in a stick, `cakepass keyfile create
      /run/media/$USER/<stick>/cakepass.key`, then
      `cakepass security --new-keyfile /run/media/$USER/<stick>/cakepass.key`;
      `cakepass config` shows the path; `cakepass list` works with the stick in
- [ ] **Unplug the stick** and run `cakepass list`: a plain message that the key
      file cannot be read (with the path), asked *before* the password
- [ ] Plug it in again; on FAT/exFAT you get a warning that others can read it
      (expected; the stick itself must be kept safe)
- [ ] **Wrong key file**: `cakepass keyfile create /tmp/other.key`, then
      `CAKEPASS_KEYFILE=/tmp/other.key cakepass list` → the same message as a
      wrong password, plus which key file was used
- [ ] Copy the key file to a second stick, and open a copy of the vault with
      that copy: `cakepass --keyfile <copy> --vault <vault copy> list`
- [ ] `cakepass` (the screen): log in with the stick in; `s` → Security level
      row: ← → shows "Measuring…" then the time per level; Enter + master
      password switches; the `.bak` still opens (`cakepass --vault
      ~/.local/share/cakepass/vault.enc.bak list`)
- [ ] In the screen, change the master password with the stick in; unplug the
      stick and try again → "Key file needed" message, nothing changed
- [ ] `cakepass security --no-keyfile` → the password alone opens the vault;
      `cakepass config` no longer shows the path
- [ ] A fresh setup in a throw-away place (`CAKEPASS_VAULT=/tmp/t.enc
      XDG_CONFIG_HOME=/tmp/tcfg cakepass setup`): choose a level, accept "Make a
      strong passphrase for me?", write it down, type it back (the screen is
      cleared afterwards), create a key file on the stick; then log in with it
- [ ] `cakepass --update` with a key-file vault: the update never asks for the
      key file; afterwards `cakepass list` works as before

- [ ] **The one-line installer on a clean Arch install**, both commands from the
      README (`gh api … | bash` and the `curl … $(gh auth token)` variant).
      These were not run against the real private repository here (no GitHub
      login in the sandbox). Check: tools installed, `~/cakepass` cloned,
      `makepkg` builds and runs the tests, `cakepass --version` works, the wizard starts.
- [ ] The wizard in your own terminal: answer the animation question both ways;
      `cakepass config` shows what you chose
- [ ] `cakepass` shows the spinning 3D logo (kitty, Alacritty, Konsole, GNOME
      Terminal); with `cakepass config set animation off` you get a still logo
- [ ] After `exit` in the line mode (`cakepass shell`) the screen is empty and you cannot
      scroll back to displayed passwords
- [ ] `cd packaging/arch && makepkg -si` by hand works too
- [ ] After installing: `cakepass --version`, and tab completion in a new terminal
      (`cakepass <Tab><Tab>`) in bash, zsh or fish
- [ ] **Clipboard on Wayland** (`wl-clipboard`): `cakepass get <name>` → pasting
      works, and after 20 s `wl-paste` returns nothing
- [ ] **Clipboard on X11** (`xclip`): the same. Copy something else within 20 s;
      that must NOT be cleared
- [ ] Clipboard and closing the terminal: start `cakepass get`, close the window
      at once; after 20 s the clipboard must still be empty
- [ ] Clipboard history (Klipper/cliphist/CopyQ): check whether the password
      stays in there. If so: turn the history off or exclude cakepass. On
      Wayland, `wl-paste --list-types` right after `cakepass get` lists
      `x-kde-passwordManagerHint` (Omarchy's history then skips it)
- [ ] Hidden prompt: no characters appear while typing the master password,
      and Ctrl+C restores the terminal
- [ ] Colors: green ✔ and yellow warnings; no color codes with `cakepass list | cat`
      or with `NO_COLOR=1`
- [ ] Interactive mode: after the idle time "Locked automatically" appears
- [ ] **The real update**: in `~/cakepass` make a small change (e.g. a text in
      `README.md`), commit and push it from a second copy, then type
      `cakepass --update`. Check: the message shows the change, `makepkg` builds and
      installs, `cakepass --version` shows the new commit, and `cakepass list` still
      works with your vault
- [ ] `cakepass --update --check` says "already have the newest version" when up to date
- [ ] `cakepass --update --auto on`, then `systemctl --user list-timers` shows
      `cakepass-update.timer`. Test it directly:
      `systemctl --user start cakepass-update.service` and
      `journalctl --user -u cakepass-update.service`
- [ ] Desktop notification (install `libnotify`) appears for a new version
- [ ] Does `git -C ~/cakepass fetch` work without a password prompt? If not, the
      daily check cannot run (manual updating still works)
- [ ] Core dumps: open CakePass (`cakepass`), run
      `kill -SEGV $(pgrep -x cakepass)` in a second terminal and then
      `coredumpctl list` → no dump of cakepass
- [ ] mlock limit on your real system: `ulimit -l` and `cakepass info`
- [ ] Export to a USB stick (FAT/exFAT) and import it again

### Screen mode (arrow keys) – new in step 10

- [ ] `cakepass` → log in → the screen appears; `?` shows the help; the bottom
      line shows the keys
- [ ] **Clipboard**: select an item, `c`, paste it somewhere (Ctrl+V): it is the
      password; the status line counts down; after 20 s `wl-paste` (or
      `xclip -o -selection clipboard`) is empty. Same for `u` (username) and `m` (e-mail)
- [ ] Add a login with `a`: type in every field, Ctrl+R shows the password,
      Ctrl+G opens the generator, Ctrl+S saves; `cakepass get <name> --show` in
      another terminal shows exactly what you typed
- [ ] **Paste an API key** (Ctrl+Shift+V) into the API key field: it arrives
      complete and no letter in it triggers a shortcut
- [ ] Edit (`e`): "(unchanged)" keeps the password; typing replaces it
- [ ] Delete (`d`): Enter alone does NOT delete; ← then Enter (or `y`) does
- [ ] Enter on an item shows the password; it hides after 10 s and when you
      press ↓
- [ ] **Resize** the window (drag the corner, tile it, zoom with Ctrl+=/−): the
      screen redraws cleanly; make it tiny → "Terminal too small"; bigger → back
- [ ] **Narrow** window (60–79 columns): details next to the list or below it
      (when it is tall), nothing garbled
- [ ] **Terminals**: kitty, Alacritty, GNOME Terminal/Console, Konsole: lines,
      colors, the pink selection bar, the cursor only in text fields
- [ ] **The Linux console** (Ctrl+Alt+F3, log in, run `cakepass`): readable
      lines and colors (with `LANG=C cakepass` you get `+-|` instead)
- [ ] **SSH** from another computer (`ssh laptop`, then `cakepass`)
- [ ] **tmux** (and screen): open it inside tmux; detach/attach; after quitting
      no password is in tmux's scrollback (`Ctrl+B [` and scroll up)
- [ ] **Idle lock**: set the auto-lock to 1 minute in settings (`s`), wait: it
      locks, the screen is cleared and the terminal works normally
- [ ] Close the laptop lid for longer than the lock time, open it: CakePass has
      locked itself (or locks at once)
- [ ] **Ctrl+C** in the screen, and closing the terminal window while it is open,
      and `kill <pid>` from another terminal: the terminal is normal afterwards
      (cursor visible, typing echoes; otherwise type `reset`)
- [ ] `NO_COLOR=1 cakepass` and `cakepass --no-color`: no colors, selection in
      reverse video
- [ ] `cakepass --no-tui` and `cakepass shell`: the old line mode
- [ ] Settings (`s`): animation off → next start shows a still logo; change the
      master password there (asks the current one first) and log in with the new one
