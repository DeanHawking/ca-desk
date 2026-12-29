# CA Desk

A graphical interface for Easy-RSA on Linux. It works on Wayland and X11.

Use it to run your own certificate authority (CA) for internal sites, VPN, mTLS and Kubernetes without typing commands in a terminal. All work with keys and signatures is done by the usual `easyrsa`: the app runs it and shows the result. The CA folder stays compatible with the terminal.

## What it can do

- **CAs.** Creates root and intermediate CAs, signs an intermediate CA with its parent, renews it and shows the chain of trust.
- **Certificates.** Creates server and client certificates, renews and revokes them, finds them by name, domain or serial number.
- **Requests (CSR).** Creates, imports and signs them, and saves them to a file.
- **Export.** PEM files, a set for Kubernetes and Vault, or one `.p12` file.
- **Revocation list (CRL).** Updates it and warns when it is about to expire.
- **Warnings.** An expired or revoked CA, a wrong signature, a key that other users can read.
- **Commands.** Shows everything that it runs and changes (`F12`).

## Run

```bash
# Install GTK, the interface library and Easy-RSA
sudo apt install libgtk-4-1 libadwaita-1-0 easy-rsa openssl
# Allow the file to run
chmod +x ca-desk
# Start the app
./ca-desk
```

## Build it yourself

```bash
# Install the build tools and GTK headers
sudo apt install build-essential pkg-config libgtk-4-dev libadwaita-1-dev libssl-dev easy-rsa openssl
# Run the tests with real Easy-RSA
cargo test
# Build the program: target/release/ca-desk
cargo build --release
```

Rust 1.92 or newer is required.

## CA settings (vars)

The **CA** tab → **Edit the settings (vars)**. Every CA has its own file.

- A line that starts with `#` is turned off.
- Easy-RSA checks the text before it is saved.
- The previous text stays in `.ca-desk/vars.bak`.
- The forms take the validity and the key type from this file.
- The forms override `EASYRSA_REQ_CN`, `EASYRSA_NO_PASS`, `EASYRSA_CP_EXT`, `EASYRSA_START_DATE` and `EASYRSA_END_DATE`: the app ignores these lines.

## Working without the app

A CA folder is an ordinary Easy-RSA folder. You can move it and continue in a terminal:

```bash
# Open the folder of the CA, not its "pki" subfolder
cd ~/my-ca
# Show the CA
/usr/share/easy-rsa/easyrsa show-ca
```

`pki/` contains only what Easy-RSA creates. The files of the app are next to it, in the hidden folder `.ca-desk/`:

| File | Purpose |
|---|---|
| `state.toml` | The marks "Created at once" and "Signed request" |
| `chain.pem` | The parent CAs, only for an intermediate CA |
| `previous.pem` | Old certificates of this CA, if it was renewed |
| `vars.bak` | The previous text of `vars` |

If a root CA and its intermediate CA are both in the list, the intermediate one is shown under the root. The full chain is on the **CA** tab → **Chain of trust**.

Every CA is independent: it has its own folder and its own `.ca-desk`, and is added and created separately. So you can switch any of them to plain `easyrsa` without touching the others. If the PKI has a name other than `pki` (for example, `my-pki`), that folder itself is the CA folder, and `.ca-desk` is inside it.

You can delete `.ca-desk`: the CA will keep working, only these marks, the chain and the backup will be lost. When you move a CA, take its whole folder, not just `pki`.

## Security

- **Somebody else's CA folder.** Easy-RSA runs the files `vars` and `openssl-easyrsa.cnf` as code. Viewing a CA runs nothing, but the first action does. That is why the app asks whether you trust a folder before adding it.
- **Signatures.** The app checks the signature of every CA in the chain. A CA with a wrong signature cannot be installed and does not issue certificates.
- **Revoked CA.** It does not issue, renew or sign certificates, and neither do the CAs below it. The app knows about the revocation only if the CA that made it is in the list too.
- **Keys.** If the access rights let other users read a key, a warning with a **Fix** button appears at the top.
- **Working at the same time.** Two copies of the app wait for each other. The app cannot stop a terminal, so do not run `easyrsa` in parallel with it.
- **Long output.** The first 1 MB and the last 64 KB of a command's output are kept.

## Renewing an intermediate CA

The **CA** tab → **Renew this CA**. The parent CA signs the same key again under the name `sub-2`.

- Certificates issued earlier work with the old CA certificate until they expire.
- New and renewed ones use the new CA certificate.
- The app picks the right chain itself during export.
- Revoke the old CA certificate only after everything signed with it has been renewed.

## Debugging

Press `F12`. A panel opens at the bottom of the window, similar to a terminal: the commands that the app passes to `easyrsa`, their output live and the result. File changes that the app makes itself, without a command, are there too: each is one line that starts with `#`. The panel never shows passwords.

- You can change the height of the panel with the mouse.
- **Verbose** shows the internal steps of Easy-RSA in the next commands.
- The copy button takes everything, `Ctrl+C` only the selected text.
- An open form covers part of the panel. Close the form to read everything.

## Where things are

Code without windows (`src/`):

| File | What it does |
|---|---|
| `model.rs` | Describes CAs, certificates and requests |
| `store.rs`, `index.rs` | Read a CA folder |
| `state.rs` | Files of the app in the `.ca-desk` folder |
| `ops/` | Actions. Each one is a separate structure |
| `easyrsa.rs`, `process.rs` | Run `easyrsa` and pass passwords to it |
| `journal.rs`, `highlight.rs` | Record and color the commands |
| `vars.rs` | Reads the CA settings from the `vars` file |
| `family.rs` | Links between CAs |
| `library.rs` | The list of CAs and the settings of the app |
| `health.rs` | Warnings about the state of a CA |
| `x509.rs`, `validate.rs`, `files.rs`, `clock.rs` | Certificates, field checks, files, dates |
| `config.rs` | The settings file of the app |
| `wayland_compat.c` | Works around a crash of GTK 4.18 on new versions of COSMIC |

Windows (`src/ui/`):

| File | What it does |
|---|---|
| `window.rs` | The main window |
| `sidebar.rs` | The list of CAs on the left |
| `pages/` | Tabs |
| `dialogs/` | Forms |
| `form.rs`, `widgets.rs` | Shared parts |
| `commands.rs`, `colored.rs`, `theme.rs` | The command panel, colored text and appearance |

Tests (`tests/`): `lifecycle.rs` covers the full cycle, `regressions.rs` every fixed bug, `settings.rs` the `vars` file, `family.rs` links between CAs, `security.rs` signatures, access rights and damaged files, `state.rs` the `.ca-desk` folder, `library.rs` the list of CAs and warnings, `compatibility.rs` work with the folder in a terminal.

Where to start reading:

1. `src/model.rs`: what data there is.
2. `src/store.rs`: how it is read from a CA folder.
3. `src/ops/certificate.rs`: a simple action, from the form fields to the `easyrsa` command.
4. `src/ui/dialogs/certificate.rs`: the form that starts this action.

## How to add something new

**An action:**

1. Create a structure in `src/ops/` and implement `Operation` for it. The `refresh` method reads the CA again after the folder is locked, because the data in the form may be out of date. Pass what the user has seen (a certificate or a request) in a separate field and compare it in `run`.
2. Add a form in `src/ui/dialogs/`.
3. Add a test.

Run commands only through `process.rs` and change files only through `files.rs`. Then everything is visible in the command panel. `cargo clippy` enforces this (the rules are in `clippy.toml`).

**A tab:** implement `Page` in `src/ui/pages/` and add it to `all()`.

The `EASYRSA_BIN` variable selects another Easy-RSA.

## License

The code is under [MIT](LICENSE.md). The symbolic icons come from Adwaita (GNOME Project) and have their own license: LGPL-3.0 or CC BY-SA 3.0.
