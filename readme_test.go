package traefik_gelf_middleware

import (
	"os"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// readmeKeys returns the first-column keys of the README table after marker.
func readmeKeys(t *testing.T, marker string) []string {
	t.Helper()
	b, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	_, table, ok := strings.Cut(string(b), marker)
	if !ok {
		t.Fatalf("README.md lacks %q", marker)
	}
	var keys []string
	row := regexp.MustCompile("^\\| `([^`]+)` \\|")
	for _, line := range strings.Split(table, "\n")[1:] {
		if !strings.HasPrefix(line, "|") {
			if len(keys) > 0 {
				break
			}
			continue
		}
		if m := row.FindStringSubmatch(line); m != nil {
			keys = append(keys, m[1])
		}
	}
	sort.Strings(keys)
	return keys
}

// configKeys lists the dotted json keys of the leaf settings of a config struct.
func configKeys(typ reflect.Type, prefix string) []string {
	var keys []string
	for i := 0; i < typ.NumField(); i++ {
		f := typ.Field(i)
		key := prefix + strings.Split(f.Tag.Get("json"), ",")[0]
		if f.Type.Kind() == reflect.Struct {
			keys = append(keys, configKeys(f.Type, key+".")...)
		} else {
			keys = append(keys, key)
		}
	}
	return keys
}

func TestReadmeDocumentsEverySetting(t *testing.T) {
	want := configKeys(reflect.TypeOf(Config{}), "")
	sort.Strings(want)
	if got := readmeKeys(t, "<!-- config-table"); !reflect.DeepEqual(got, want) {
		t.Errorf("README configuration keys\n got %v\nwant %v", got, want)
	}
}

func TestReadmeDocumentsEveryField(t *testing.T) {
	var want []string
	for _, f := range knownFields {
		want = append(want, "_"+f)
	}
	sort.Strings(want)
	if got := readmeKeys(t, "<!-- field-table"); !reflect.DeepEqual(got, want) {
		t.Errorf("README GELF fields\n got %v\nwant %v", got, want)
	}
}
