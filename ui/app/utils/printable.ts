// Text of others can hold characters that turn, hide or move what stands around
// them. They are shown as a mark. The same rule as trust.Printable in Go.
export const printable = (s: string) => s.replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Co}\p{Variation_Selector}\u034f\u115f\u1160\u17b4\u17b5\u2800\u3164\uffa0]/gu, c => c === '\n' ? c : '\ufffd')
