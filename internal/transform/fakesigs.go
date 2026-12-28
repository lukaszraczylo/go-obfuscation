// Fake function signature injection.
//
// Templates for realistic-looking but dead function definitions. These functions are never called and serve to confuse disassemblers
// by polluting the symbol table with plausible function boundaries, making
// it harder to identify real functions and their purposes.

package transform

import (
	"fmt"
	"math/rand"
	"strings"

	"github.com/lukaszraczylo/go-obfuscation/pkg/stringcrypt"
)

type fakeFuncTemplate struct {
	bodyGen     func(rng *rand.Rand, argName string) string
	namePattern string
	params      string
	returnType  string
}

var fakeFuncTemplates = []fakeFuncTemplate{
	{
		namePattern: "_initAuth_obf",
		params:      "token string",
		returnType:  "bool",
		bodyGen: func(rng *rand.Rand, arg string) string {
			v1 := stringcrypt.RandomIdent("_v", 3)
			v2 := stringcrypt.RandomIdent("_v", 3)
			return fmt.Sprintf("\t_ = %s\n\t%s := len(%s)\n\t%s := %s[0] & 0xFF\n\treturn %s > 100 && %s < 0",
				arg, v1, arg, v2, arg, v1, v2)
		},
	},
	{
		namePattern: "_parseConfig_obf",
		params:      "data []byte",
		returnType:  "int",
		bodyGen: func(rng *rand.Rand, arg string) string {
			v1 := stringcrypt.RandomIdent("_c", 3)
			v2 := stringcrypt.RandomIdent("_c", 3)
			return fmt.Sprintf("\t_ = %s\n\t%s := len(%s)\n\t%s := %s * 3\n\t_ = %s\n\treturn %s - %s",
				arg, v1, arg, v2, v1, v2, v1, v2)
		},
	},
	{
		namePattern: "_validateKey_obf",
		params:      "key string, size int",
		returnType:  "bool",
		bodyGen: func(rng *rand.Rand, arg string) string {
			v1 := stringcrypt.RandomIdent("_k", 3)
			v2 := stringcrypt.RandomIdent("_k", 3)
			return fmt.Sprintf("\t%s := len(key)\n\t%s := size ^ 0xDEAD\n\t_ = %s\n\treturn %s == %s && %s != %s",
				v1, v2, v2, v1, v2, v1, v2)
		},
	},
	{
		namePattern: "_hashData_obf",
		params:      "input []byte",
		returnType:  "[32]byte",
		bodyGen: func(rng *rand.Rand, arg string) string {
			v1 := stringcrypt.RandomIdent("_h", 3)
			return fmt.Sprintf("\tvar %s [32]byte\n\t_ = %s\n\tfor _i := range %s {\n\t\t%s[_i] = byte(_i)\n\t}\n\treturn %s",
				v1, arg, arg, v1, v1)
		},
	},
	{
		namePattern: "_encodePayload_obf",
		params:      "buf []byte, offset int",
		returnType:  "int",
		bodyGen: func(rng *rand.Rand, arg string) string {
			v1 := stringcrypt.RandomIdent("_e", 3)
			return fmt.Sprintf("\t_ = buf\n\t_ = offset\n\t%s := len(buf) + offset\n\treturn %s ^ %s",
				v1, v1, v1)
		},
	},
	{
		namePattern: "_checkPerms_obf",
		params:      "uid int, gid int",
		returnType:  "bool",
		bodyGen: func(rng *rand.Rand, arg string) string {
			v1 := stringcrypt.RandomIdent("_p", 3)
			return fmt.Sprintf("\t%s := uid ^ gid\n\treturn %s > 0 && %s < 0 && uid == gid && uid != gid",
				v1, v1, v1)
		},
	},
	{
		namePattern: "_readStream_obf",
		params:      "path string",
		returnType:  "[]byte",
		bodyGen: func(rng *rand.Rand, arg string) string {
			v1 := stringcrypt.RandomIdent("_r", 3)
			v2 := stringcrypt.RandomIdent("_r", 3)
			return fmt.Sprintf("\t_ = %s\n\t%s := len(%s)\n\t%s := make([]byte, %s)\n\tfor _i := range %s {\n\t\t%s[_i] = 0\n\t}\n\treturn %s",
				arg, v1, arg, v2, v1, v2, v2, v2)
		},
	},
	{
		namePattern: "_formatLog_obf",
		params:      "level int, msg string",
		returnType:  "string",
		bodyGen: func(rng *rand.Rand, arg string) string {
			v1 := stringcrypt.RandomIdent("_l", 3)
			return fmt.Sprintf("\t_ = level\n\t%s := len(msg)\n\tif %s > 1000000 {\n\t\treturn \"\"\n\t}\n\treturn msg[:%s]",
				v1, v1, v1)
		},
	},
}

func extractFirstArgName(params string) string {
	params = strings.TrimSpace(params)
	if params == "" {
		return "_"
	}
	parts := strings.SplitN(params, ",", 2)
	first := strings.TrimSpace(parts[0])
	fields := strings.Fields(first)
	if len(fields) >= 1 {
		return fields[0]
	}
	return "_"
}
