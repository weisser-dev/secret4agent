// UI strings. English is the default; German is selected from the browser language.
const STRINGS = {
  en: {
    title: 'Secret request',
    loading: 'Loading…',
    name: 'Secret',
    purpose: 'Purpose',
    destination: 'Destination',
    requester: 'Requested by',
    expires: 'Expires',
    fingerprint: 'Key fingerprint',
    hint: 'The value is encrypted in this browser for this request only. The server stores ciphertext and deletes it after the single redemption or on expiry.',
    valueLabel: 'Secret value',
    send: 'Encrypt and send',
    decline: 'Decline',
    pending: 'Check name, purpose and destination before you enter the value.',
    sent: 'Encrypted and sent. The agent daemon will redeem it once. You can close this page.',
    declinedNow: 'Request declined. Nothing was sent.',
    status_approved: 'This request already has a value and waits for redemption.',
    status_redeemed: 'This request was already delivered.',
    status_declined: 'This request was declined.',
    status_expired: 'This request has expired.',
    notFound: 'Request not found or expired.',
    empty: 'Please enter a value.',
    unsupported: 'This browser cannot encrypt here (WebCrypto needs HTTPS).',
    failed: 'Sending failed. Nothing was stored.',
    confirmDecline: 'Decline this request?',
    inMinutes: 'in {m} min',
    noToken: 'This link is incomplete. Open the exact approval link you received (including the part after #).',
    status_revoked: 'This request was revoked.',
    dashTitle: 'Secret requests',
    dashHint: 'Metadata only. Values are entered exclusively through the exact approval link the agent sent you.',
    dashEmpty: 'No requests.',
    colName: 'Secret', colPurpose: 'Purpose', colDestination: 'Destination', colRequester: 'Agent',
    colExpires: 'Expires', colStatus: 'Status', colAction: '',
    revoke: 'Revoke', confirmRevoke: 'Revoke this request? The agent has to ask again.',
  },
  de: {
    title: 'Anfrage für ein Secret',
    loading: 'Lädt…',
    name: 'Secret',
    purpose: 'Zweck',
    destination: 'Ziel',
    requester: 'Angefragt von',
    expires: 'Läuft ab',
    fingerprint: 'Schlüssel-Fingerabdruck',
    hint: 'Der Wert wird in diesem Browser nur für diese Anfrage verschlüsselt. Der Server speichert nur Chiffretext und löscht ihn nach der einmaligen Einlösung oder beim Ablauf.',
    valueLabel: 'Wert',
    send: 'Verschlüsseln und senden',
    decline: 'Ablehnen',
    pending: 'Prüfe Name, Zweck und Ziel, bevor du den Wert eingibst.',
    sent: 'Verschlüsselt und gesendet. Der Agent-Daemon löst ihn einmal ein. Du kannst die Seite schließen.',
    declinedNow: 'Anfrage abgelehnt. Es wurde nichts gesendet.',
    status_approved: 'Für diese Anfrage wurde schon ein Wert gesendet; sie wartet auf die Einlösung.',
    status_redeemed: 'Diese Anfrage wurde bereits zugestellt.',
    status_declined: 'Diese Anfrage wurde abgelehnt.',
    status_expired: 'Diese Anfrage ist abgelaufen.',
    notFound: 'Anfrage nicht gefunden oder abgelaufen.',
    empty: 'Bitte einen Wert eingeben.',
    unsupported: 'Dieser Browser kann hier nicht verschlüsseln (WebCrypto braucht HTTPS).',
    failed: 'Senden fehlgeschlagen. Es wurde nichts gespeichert.',
    confirmDecline: 'Diese Anfrage ablehnen?',
    inMinutes: 'in {m} Min.',
    noToken: 'Dieser Link ist unvollständig. Öffne den exakten Freigabe-Link, den du bekommen hast (inklusive des Teils nach #).',
    status_revoked: 'Diese Anfrage wurde widerrufen.',
    dashTitle: 'Secret-Anfragen',
    dashHint: 'Nur Metadaten. Werte werden ausschließlich über den exakten Freigabe-Link eingegeben, den der Agent dir geschickt hat.',
    dashEmpty: 'Keine Anfragen.',
    colName: 'Secret', colPurpose: 'Zweck', colDestination: 'Ziel', colRequester: 'Agent',
    colExpires: 'Läuft ab', colStatus: 'Status', colAction: '',
    revoke: 'Widerrufen', confirmRevoke: 'Diese Anfrage widerrufen? Der Agent muss neu anfragen.',
  },
};

const lang = (navigator.languages || [navigator.language || 'en']).map((l) => l.slice(0, 2)).find((l) => STRINGS[l]) || 'en';
document.documentElement.lang = lang;

export function t(key, vars = {}) {
  const s = STRINGS[lang][key] ?? STRINGS.en[key] ?? key;
  return s.replace(/\{(\w+)\}/g, (_, k) => String(vars[k] ?? ''));
}

export function applyStrings(root = document) {
  for (const el of root.querySelectorAll('[data-i18n]')) el.textContent = t(el.dataset.i18n);
}
