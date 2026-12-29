# Changelog

## 1.0.0 — 2026-12-29

- Adopt independent GoVault Plus `1.0.0` versioning anchored on the MIT `txchen/govault` `v0.9.5` base (excluding upstream `LicenseRef-MITNC-1.0` commits from `0723d8c` onward).
- Cherry-pick MIT-clean commit `4009342`: auto-prompt biometric unlock on locked SSH signing requests while keeping password fallback alive without looping.
- Cherry-pick MIT-clean commit `506a709`: switch item action buttons (`detail-favorite`, `detail-clone`, `detail-archive`, `detail-unarchive`) to `ui.IconButton` with tooltips and stateful favorite labels; remove unused `toggleFavorite` key across all 10 locales and regenerate `catalog_gen.go`.
- Annotate 4 verified intentional no-op stubs (`clipboard_other.go`, `demo/demo.go`, `secureinput_other.go`) with `@zombie-exempt(...)` and register `.zombie-ledger.json`.
- Register `.core-manifest.json` with `local_guards` and official Bitwarden/Vaultwarden protocol compatibility radar tracks (zero GPL/AGPL code copying).

## 0.9.5 — 2026-12-05

- Upgrade the desktop UI to NSGo v0.5.0. Icons and vault panes retain their widths, and the password generator’s scroll area can shrink when space is limited.
