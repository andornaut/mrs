# Mr. Secretary (mrs)

[![Test](https://github.com/andornaut/mrs/actions/workflows/test.yml/badge.svg)](https://github.com/andornaut/mrs/actions/workflows/test.yml)
[![Release](https://github.com/andornaut/mrs/actions/workflows/release.yml/badge.svg)](https://github.com/andornaut/mrs/actions/workflows/release.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/license/MIT)

A command line secrets manager for Linux and macOS. Secrets are organised into
encrypted vaults: one file each, edited in `$VISUAL` or `$EDITOR`, searched
with regular expressions.

## Installation

Archives are published on the
[releases page](https://github.com/andornaut/mrs/releases): one per tagged
version, plus a `dev` release rebuilt on every push to `main`.

| Platform            | Asset                     |
| ------------------- | ------------------------- |
| Linux x86_64        | `mrs_linux_x86_64.tar.gz` |
| Linux arm64         | `mrs_linux_arm64.tar.gz`  |
| macOS Apple Silicon | `mrs_darwin_arm64.tar.gz` |

Releases also carry `checksums.txt`. Download it beside the archive,
verify, then install the binary:

```bash
sha256sum --check --ignore-missing checksums.txt   # macOS: shasum -a 256 instead of sha256sum
tar -xzf mrs_linux_x86_64.tar.gz mrs
sudo install -m 755 mrs /usr/local/bin/mrs
```

To compile from source, with [Go](https://go.dev/doc/install) 1.27 or later and
[Make](https://www.gnu.org/software/make/):

```bash
git clone https://github.com/andornaut/mrs.git
cd mrs
make install
```

`make install` copies the binary to `/usr/local/bin` with `sudo`; `PREFIX`
chooses another destination.

## Getting started

```bash
mrs vault add personal   # asks for a new password, twice
mrs add                  # opens an editor: type secrets, save and quit
mrs search bank          # prints the secrets whose key matches
```

In the editor, the first line of a secret is its key, and a blank line starts
the next secret:

```text
bank account
number: 1234

email
user@example.com
```

A forgotten password cannot be recovered.

## Secrets

- A vault holds secrets separated by blank lines. A line of nothing but spaces
  or tabs separates them too, and is written back as a blank one.
- The first line of a secret is its key; the rest is its value.
- Every other line is kept as typed, including indentation, trailing spaces and
  a leading `#`. Carriage returns at the end of a line, and a byte order mark at
  the start of a file, are dropped.
- Secrets are sorted by key, ignoring case, when imported or saved. Two may
  share a key, and `mrs` warns when they do.
- `mrs add` opens the editor on an empty buffer, and `mrs edit` on the vault's
  secrets.
- An edit that changes nothing, or an add that adds nothing, does not write the
  vault. An editor that returns before you save, such as `code` without
  `--wait`, has that result. One that exits with an error leaves the vault
  unchanged.

## Commands

| Command                                        | Does                             |
| ---------------------------------------------- | -------------------------------- |
| `mrs add`                                      | Add secrets in an editor         |
| `mrs edit`                                     | Edit secrets in an editor        |
| `mrs search <regular expression>...`           | Print matching secrets           |
| `mrs export`                                   | Print every secret               |
| `mrs vault ls`                                 | Print vault names                |
| `mrs vault default`                            | Print the default vault          |
| `mrs vault add <name>`                         | Add a vault                      |
| `mrs vault change-password <name>`             | Re-encrypt under a new password  |
| `mrs vault rename <source-name> <target-name>` | Rename a vault                   |
| `mrs vault rm <name>`                          | Delete a vault, after confirming |

`search` ignores case and matches keys only. With `--full` it matches values
too, and `^` and `$` match at each line. Each argument is a pattern of its own,
and they are joined by whitespace: `mrs search bank account` matches
`bank account`, and `mrs search 'aws|gcp' prod` requires `prod`.

`mrs --version` prints the version, and `-h`, `--help` works on every command.

## Flags

| Flag                        | Commands                                                                | Meaning                                                               |
| --------------------------- | ----------------------------------------------------------------------- | --------------------------------------------------------------------- |
| `-v`, `--vault`             | `add`, `edit`, `search`, `export`                                       | the vault's name, or the start of it                                  |
| `--file`                    | `add`, `edit`, `search`, `export`                                       | the path of a vault file, instead of a name                           |
| `-p`, `--password-file`     | `add`, `edit`, `search`, `export`, `vault add`, `vault change-password` | a file holding the vault's password (the new vault's, on `vault add`) |
| `-n`, `--new-password-file` | `vault change-password`                                                 | a file holding the password to change it to                           |
| `-i`, `--import-file`       | `vault add`                                                             | a file of unencrypted secrets to seed the vault with                  |
| `-f`, `--full`              | `search`                                                                | match values as well as keys                                          |
| `-y`, `--yes`               | `edit`, `vault rm`                                                      | the answer to the confirmation                                        |
| `--path`                    | `vault ls`, `vault default`                                             | print paths instead of names                                          |

## Naming a vault

`add`, `edit`, `search` and `export` take a name or a prefix with `-v`. An exact
name wins over longer names that begin with it. Otherwise the prefix must fit
exactly one vault:

```text
$ mrs edit -v alph
Error: "alph" begins the name of 2 vaults: alpha, alphabet. Use the whole name of the one you mean
```

Without `-v`, they use the vault that `$MRS_DEFAULT_VAULT_NAME` names exactly,
or the only vault. No vaults, or several with nothing configured, is an error.

The commands that create, re-key, rename or delete a vault take its whole name
as an argument, never a prefix:

```text
$ mrs vault rm alph
Error: vault "alph" not found. Did you mean "alpha"?
```

Names may hold ASCII letters, digits, `_` and `-`, up to 200 characters. If
several vault files carry one name, as after copying a vault from another
machine, using that name is an error that lists the path of each.

## A vault kept elsewhere

`add`, `edit`, `search` and `export` also take `--file`, which names a vault
file by path, such as one on removable media. It cannot be combined with `-v`:

```console
$ mrs search --file /mnt/usb/work.<salt> aws
Password for vault /mnt/usb/work.<salt>:
1 secret matched "aws" in vault /mnt/usb/work.<salt>
```

- The file must keep its `<name>.<salt>` filename, because the key is derived
  from the salt in it. A vault copied or moved with its salt intact opens with
  the same password.
- `add` and `edit` need write access to the directory the vault is in, for a
  lock file and the temporary file of a save.
- A vault that is a symlink is locked beside its target.
- `vault ls` does not list such a vault, and `$MRS_DEFAULT_VAULT_NAME` cannot
  name one.

## Passwords

- A new password has at least 8 characters and no newline.
- Passwords are asked for on the terminal, without echo. Without a terminal,
  pass `--password-file`.
- Trailing newlines and carriage returns in a password file are trimmed, so
  `echo 'a password' > pw` works; other whitespace is part of the password. The
  file holds at most 4096 bytes.
- A save replaces the vault and keeps no copy of it, so an edit cannot be
  undone. Keep your own backup.

## Confirmations

`mrs vault rm`, and an `mrs edit` that would empty a vault, ask first. Only `y`
or `yes`, in any case, goes ahead. `-y`, `--yes` answers in advance. Without a
terminal and without `--yes`, `mrs` fails:

```text
$ mrs vault rm old < /dev/null
Error: cannot ask "Delete vault old?": stdin is not a terminal. Use --yes to answer it
```

## Output and exit codes

stdout carries only vault names, from `vault ls` and `vault default`, and
secrets, from `export` and `search`. Warnings, errors and reports go to stderr,
and prompts to the terminal itself, so `mrs export > secrets` and
`mrs search key | less` carry the secrets alone.

```text
$ mrs search bar
Password for vault example:
1 secret matched "bar" in vault example

another secret key bar
bank account number: 1234
```

| Code  | Meaning                                                                                                                              |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------ |
| 0     | it worked                                                                                                                            |
| 1     | it failed                                                                                                                            |
| 2     | it was typed wrong: no command, an unknown command or flag, a missing or extra argument, or `--vault` and `--file` together or empty |
| 3     | `mrs search` ran and matched nothing                                                                                                 |
| 128+n | a signal ended it: 129 SIGHUP, 130 SIGINT, 131 SIGQUIT, 143 SIGTERM                                                                  |

## Files

`$MRS_HOME` and `$MRS_TEMP` stand for the directories in
[Configuration](#configuration), whether set or defaulted.

| Path                                           | Holds                                                |
| ---------------------------------------------- | ---------------------------------------------------- |
| `$MRS_HOME/vaults/<name>.<salt>`               | the vault, mode 0600                                 |
| `$MRS_HOME/vaults/<name>.lock`                 | the lock on the name, empty                          |
| `$MRS_TEMP/mrs/<run>/`                         | decrypted secrets while an editor is open, mode 0700 |
| `$MRS_TEMP/mrs/unsaved-<random>/<name>.<salt>` | an edit that could not be saved, encrypted           |

Under the system temporary directory, `mrs-<uid>` takes the place of `mrs`.

### Decrypted secrets

- The per-run directory is removed when `mrs` exits, including on SIGHUP,
  SIGINT, SIGQUIT and SIGTERM. After a SIGKILL or a power loss, delete it by
  hand: no later run does.
- SIGHUP and SIGTERM discard an edit that is still open in the editor. SIGINT
  and SIGQUIT do not end `mrs` while an editor has the terminal, so Ctrl-C can
  stop a command run from the editor.
- When `add` or `edit` cannot write the vault, the error names an `unsaved-`
  file that holds the edit, encrypted with the vault's password. Read it with
  `mrs export --file`, or copy it over the vault, before you log out or restart,
  which can clear the temporary directory. `mrs` never removes the file.

### Locks

- One process at a time may write a vault or claim its name. Another is refused:

  ```console
  $ mrs vault rm work --yes
  Error: vault work is locked by another process. Wait for that process to finish, or stop it, then try again
  ```

- Reads take no lock, and never see a half-written vault.
- A lock file stays after its vault is deleted, or after a process dies, and
  does not block later commands. One that cannot be opened is repaired
  automatically.

### Permissions and unexpected files

- `mrs` removes group and other access from the vault directory, from a vault
  when it saves it, and from `$MRS_TEMP/mrs`, which must be a directory you own
  and not a symlink.
- A file in the vault directory that is not named like a vault is reported on
  stderr, unless it is hidden, and left alone.
- A vault that is a directory, or a symlink whose target is missing, is listed
  with a warning. It keeps its name and can be renamed or deleted; only the
  commands that read it fail.

## Configuration

| Environment variable     | Sets                                                    | Default                                                 |
| ------------------------ | ------------------------------------------------------- | ------------------------------------------------------- |
| `VISUAL`, then `EDITOR`  | the editor that `add` and `edit` open                   | the first of `vim`, `vi` and `nano` on `PATH`           |
| `MRS_DEFAULT_VAULT_NAME` | the exact name of the vault to use without `--vault`    | the only vault, if there is one                         |
| `MRS_HOME`               | the absolute path of the directory that holds `vaults/` | `$XDG_DATA_HOME/mrs`, else `$HOME/.local/share/mrs`     |
| `MRS_TEMP`               | where decrypted secrets are written during an edit      | `$XDG_RUNTIME_DIR`, else the system temporary directory |

`$VISUAL` and `$EDITOR` may carry arguments. Quote a path that contains spaces.

An editor can write swap, history, backup and undo files that hold secrets in
places that `mrs` does not clean up. When `mrs` falls back to `vim`, it passes
options that turn these off. An editor named in `$VISUAL` or `$EDITOR` runs
exactly as given, so `EDITOR=vim` has no such protection. To give it the same
options:

```bash
export EDITOR='vim -n -i NONE -c "set nobackup nowritebackup noundofile"'
```

## Encryption

- [256-bit AES-GCM](https://datatracker.ietf.org/doc/html/rfc5288), stored as
  `nonce|ciphertext|tag` with a random 96-bit nonce per save. The code in
  [`internal/crypto`](./internal/crypto/crypto.go) is copied from
  [cryptopasta](https://github.com/gtank/cryptopasta), which is in the public
  domain under CC0.
- PBKDF2-SHA256, 600,000 iterations, over a random 32 character salt that is
  unique per vault and carried in its filename.
- A vault written with the earlier 4,096 iterations is not read, and `mrs` says
  so when given its password. Open and save it with v0.1.7, which re-encrypts it
  at 600,000.

## Developing

`make check` needs Docker. It runs every check in stock containers, on a
read-only copy of the source and without host credentials. The other targets run
on the host:

```bash
make check   # lint, format check, race tests, 60 seconds of fuzzing, platform builds
make test    # unit and end-to-end tests, with the race detector and coverage
make lint    # golangci-lint
make fmt     # golangci-lint formatters
make build   # stripped mrs binary
```

- [`internal/`](./internal) holds unit tests, beside the code they exercise.
- [`test/e2e`](./test/e2e) drives a compiled `mrs` against real vault files, a
  scripted [fake editor](./test/e2e/testdata/fakeeditor) and real encryption,
  on a pseudo-terminal where a test answers a prompt.

The [test workflow](.github/workflows/test.yml) runs on every branch and on pull
requests to `main`: the container checks on Linux, and on macOS
`tests/native/run`, which confines the native checks to a filesystem sandbox.

To release, push a semantic version tag from `main`:

```bash
git tag -a v1.0.0 -m "Release v1.0.0"
git push origin v1.0.0
```

The [release workflow](.github/workflows/release.yml) runs the tests again, then
publishes the binaries with [GoReleaser](https://goreleaser.com/). Every push to
`main` that passes the same tests replaces the `dev` release.
