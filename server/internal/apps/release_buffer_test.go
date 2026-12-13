package apps

import (
	"fmt"
	idv1 "github.com/DesCaldnd/OxwaldApi/go/gen/oxwald/id/v1"
	"testing"
)

func TestBufferMacImageMigration(t *testing.T) {
	const base = "https://github.com/DesCaldnd/OxwaldBuffer/releases/download/v{version}/OxwaldBuffer-macos-arm64."
	for _, ext := range []string{"zip", "dmg"} {
		trust, err := ParseReleaseTrust(fmt.Sprintf(`{"oxwald.buffer":{"MACOS":{"ed25519_public_key":"flvJmcxn6OPwqae0IEuZ09RVJdJ2Srihfa+EahQNO8M=","download_url":"%s"}}}`, base+ext))
		if err != nil {
			t.Fatal(err)
		}
		if got := trust[releaseTarget{"oxwald.buffer", idv1.DevicePlatform_DEVICE_PLATFORM_MACOS}].downloadURL; got != base+"dmg" {
			t.Fatal(got)
		}
	}
}
