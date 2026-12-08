// Known passkey provider AAGUIDs (from the community passkey-authenticator-aaguids list).
// An all-zero AAGUID means the provider didn't identify itself.
const KNOWN: Record<string, string> = {
  "bada5566a7aa401fbd9645619a55120d": "1Password",
  "fbfc3007154e4ecc8c0b6e020557d7bd": "iCloud Keychain",
  "adce000235bcc60a648b0b25f1f05503": "Chrome on Mac",
  "ea9b8d664d011d213ce4b6b48cb575d4": "Google Password Manager",
  "08987058cadc4b81b6e130de50dcbe96": "Windows Hello",
  "d548826e79b4db40a3d811116f7e8349": "Bitwarden",
  "531126d6e717415c93203d9aa6981227": "Dashlane",
};

export function authenticatorName(aaguid: string | undefined): string | undefined {
  if (!aaguid || /^0+$/.test(aaguid)) return undefined;
  return KNOWN[aaguid.toLowerCase()] ?? `unknown (AAGUID ${aaguid})`;
}
