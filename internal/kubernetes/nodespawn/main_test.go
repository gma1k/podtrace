package nodespawn

import (
	"os"
	"testing"
)

const testMachineID = "0123456789abcdef0123456789abcdef"

var productionMachineID = MachineID

func TestMain(m *testing.M) {
	MachineID = func() string { return testMachineID }
	os.Exit(m.Run())
}
