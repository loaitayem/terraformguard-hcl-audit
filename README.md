# InfraLantern browser playground

> InfraLantern was called TerraformGuard until December 2026. The checks are the same. The version in the VS Code store still has the old name. Command ids still start with `terraformguard` and ignore comments still start with `tfguard-disable`, so you do not need to change anything. InfraLantern is our own tool. It is not made or endorsed by HashiCorp.

Audit one Terraform .tf or .tfvars file in the browser. Pick a sample, paste HCL, or open an input with the file picker or by dropping it onto the editor. Filter findings by severity, rule, and text. Review the additions-only unified diff and download SARIF 2.1.0, CSV, or Markdown.

Audits and exports run in memory. The page fetches its static assets from its host. **Verify Zero Network Egress** issues an empty same-origin fetch so you can observe the browser enforcing the `connect-src 'none'` policy. Reports use generic file aliases and omit source values. The Exposed sample uses a synthetic credential to demonstrate redaction. The score covers 16 static checks, including support for the extension's explicit suppressions. A Terraform plan and runtime checks are still needed for compliance review.

Built with AI assistance. Free to use, not to resell: see `LICENSE`.

## Local verification

Use Node 22 or later and an installed Google Chrome. Set `CHROME_PATH` if Chrome is installed at a custom path.

```sh
node scripts/bundle-engine.mjs --check
node --test test/*.test.mjs
node scripts/verify-chrome.mjs
node scripts/hygiene.mjs
```

Run `node scripts/bundle-engine.mjs` to regenerate the browser ESM from the sibling `vscode-terraformguard/src/core/`. It reads the extension sources and substitutes a browser-safe directory helper and SHA-256 implementation.

## GitHub Pages

Publish `index.html`, `.nojekyll`, `favicon.png`, `css/`, `js/`, and `LICENSE` at the static publishing root. The target project mount is `/terraformguard-hcl-audit/`. Asset paths are document-relative. The Chrome test serves the same files at both mounts using only loopback.
