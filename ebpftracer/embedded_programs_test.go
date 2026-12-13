package ebpftracer

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"regexp"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/require"
)

// Kernels before 5.2 reject a program longer than 4,096 instructions.
const preKernel52MaxInsns = 4096

// Programs that were over the limit before this check existed. They must not grow.
var overPre52Limit = map[string]int{
	"sys_enter_sendmmsg": 5915,
}

func embeddedSpecs(t *testing.T) map[string]*ebpf.CollectionSpec {
	specs := map[string]*ebpf.CollectionSpec{}
	for arch, progs := range ebpfProgs {
		for _, p := range progs {
			r, err := gzip.NewReader(base64.NewDecoder(base64.StdEncoding, bytes.NewReader(p.prog)))
			require.NoError(t, err)
			obj, err := io.ReadAll(r)
			require.NoError(t, err)
			spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(obj))
			require.NoError(t, err)
			specs[arch+"/"+p.version+"/"+p.flags] = spec
		}
	}
	require.NotEmpty(t, specs)
	return specs
}

func TestEmbeddedProgramsFitOldKernels(t *testing.T) {
	for variant, spec := range embeddedSpecs(t) {
		for name, ps := range spec.Programs {
			limit := preKernel52MaxInsns
			if l, ok := overPre52Limit[name]; ok {
				limit = l
			}
			n := ps.Instructions.Size() / 8
			require.LessOrEqualf(t, int(n), limit, "%s: %s has %d instructions", variant, name, n)
		}
	}
}

// Every read/write syscall program counts connection bytes and must be in l7SyscallPrograms,
// or it would be attached in full L7 mode when bytes-only mode cannot be set.
func TestL7SyscallProgramsListed(t *testing.T) {
	rw := regexp.MustCompile(`^sys_(enter|exit)_(read|readv|recv\w*|write|writev|send\w*)$`)
	for variant, spec := range embeddedSpecs(t) {
		require.Contains(t, spec.Maps, "l7_config", variant)
		for name := range spec.Programs {
			if rw.MatchString(name) {
				require.Truef(t, l7SyscallPrograms[name], "%s: %s missing from l7SyscallPrograms", variant, name)
			}
		}
		for name := range l7SyscallPrograms {
			require.Containsf(t, spec.Programs, name, "%s: %s listed but not in the program", variant, name)
		}
	}
}
