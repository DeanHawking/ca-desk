# Changes

## 0.11.2 - 2026-12-29

- A damaged request file is now shown on the **Requests** tab, with the reason and a delete button. Before, it kept its name in use but was not in the list. A private key with the same name is not deleted.
- The README, the changelog and the app launcher are in English.

## 0.11.1 - 2026-12-29

Fixed:

- If the settings file could not be read, the next change erased the list of CAs. Now the file is put aside as `config.json.broken`, and older copies are not overwritten. A linked settings file stays a link.
- Export to `.p12` deleted a file with the same name that had been made in the CA from the terminal. Now it stays.
- After export to `.p12` with Easy-RSA 3.2.7, a copy of the file stayed in `pki/inline/private`.
- Exporting to the same folder again closes the key to other users if its access rights were wider.
- Signing an intermediate CA again does not reuse an old certificate that has expired or has a different number of levels.
- A damaged key is no longer reported as a wrong password.
- A wrong path in `EASYRSA_BIN` is an error. Before, the app silently ran another Easy-RSA.
- Names in the forms can be separated by any spaces and line breaks.
- "Expired" showed one day more than had passed.
- After changing the parent CA in the signing form, the number of levels stays within the limit.

The code is split into smaller functions, and every file starts with a description of what it does.

## 0.11.0 - 2026-12-29

- The commands that the app passes to Easy-RSA are shown in a panel at the bottom of the main window: the command, its output live and the result. There is no separate Debug window any more. `F12` or the menu → **Show commands** opens the panel.
- File changes that the app makes itself are in this panel too. It never shows passwords.

## 0.10.0 - 2026-12-29

- The code was reorganized. Nothing changed for the user.

## 0.9.8 - 2026-12-29

- A revoked CA no longer issues, renews or signs certificates, and neither do the CAs below it.

## 0.9.7 - 2026-12-29

- An action reads the CA folder again before it runs. If the certificate or request has changed in the meantime, the app refuses instead of applying the action to another one.
- The standard GTK look instead of the COSMIC theme.
