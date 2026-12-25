const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
// Loose: the browser decides whether it really is one.
const IPV6 = /^(?=.*:.*:)[0-9a-f:.]{3,45}$/;

/** The address, if `text` is a whole one, spelled as the sensors spell it. */
export function addressIn(text: string): string | null {
  if (IPV4.test(text)) return text;
  if (!IPV6.test(text)) return null;
  try {
    return new URL(`http://[${text}]`).hostname.slice(1, -1);
  } catch {
    return null;
  }
}
