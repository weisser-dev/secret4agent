// Password managers (1Password, Google, Bitwarden, LastPass, ...) offer saved logins and new passwords on
// password fields, but the secret is neither. Where CSS can mask a text field, use one; otherwise keep
// type="password" so the value is never shown in the clear.
export function setMasked(input, masked, canMask = globalThis.CSS?.supports('-webkit-text-security', 'disc')) {
  input.type = masked && !canMask ? 'password' : 'text';
  input.classList.toggle('masked', masked && Boolean(canMask));
}
