package policy

import "testing"

// Addresses of stores stand in commands that people copy into a shell.
func TestStoreAddressesAreHarmless(t *testing.T) {
	for a, want := range map[string]bool{
		"https://bao.example.com": true, "https://bao.example.com:8200": true, "https://10.0.0.1:8200": true, "https://[fd00::1]:8200": true, "https://lab-1.vault.azure.net": true,
		"https://a$(id)": false, "https://a;id": false, "https://a`id`": false, "https://a'b": false, "https://a&b": false, "https://a_b": false, "https://[fd00::1%25eth0]": false, "https://a:x": false, "http://a": false, "https://a/b": false,
	} {
		if plainHTTPS(a) != want {
			t.Errorf("%s: %v", a, !want)
		}
	}
}
