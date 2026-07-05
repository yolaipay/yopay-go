package yopay

import (
	"fmt"
	"net/url"
	"reflect"
	"strconv"
	"strings"
)

func valuesFromStruct(input any) (url.Values, error) {
	values := url.Values{}
	if input == nil {
		return values, nil
	}
	if existing, ok := input.(url.Values); ok {
		return cloneValues(existing), nil
	}
	rv := reflect.ValueOf(input)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return values, nil
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return nil, ConfigError{Message: "query must be url.Values or struct"}
	}
	rt := rv.Type()
	for i := 0; i < rv.NumField(); i++ {
		field := rt.Field(i)
		if field.PkgPath != "" {
			continue
		}
		name, optional := parseQueryTag(field)
		if name == "-" {
			continue
		}
		if name == "" {
			name = snakeName(field.Name)
		}
		value := rv.Field(i)
		if value.Kind() == reflect.Pointer {
			if value.IsNil() {
				continue
			}
			value = value.Elem()
		}
		encoded, empty, err := encodeQueryValue(value)
		if err != nil {
			return nil, err
		}
		if empty && optional {
			continue
		}
		if empty {
			continue
		}
		values.Set(name, encoded)
	}
	return values, nil
}

func cloneValues(input url.Values) url.Values {
	values := url.Values{}
	for key, items := range input {
		values[key] = append([]string(nil), items...)
	}
	return values
}

func parseQueryTag(field reflect.StructField) (string, bool) {
	tag := field.Tag.Get("form")
	if tag == "" {
		tag = field.Tag.Get("url")
	}
	if tag == "" {
		tag = field.Tag.Get("query")
	}
	if tag == "" {
		tag = field.Tag.Get("json")
	}
	if tag == "" {
		return "", true
	}
	parts := strings.Split(tag, ",")
	name := strings.TrimSpace(parts[0])
	optional := false
	for _, part := range parts[1:] {
		if strings.TrimSpace(part) == "optional" || strings.TrimSpace(part) == "omitempty" {
			optional = true
		}
	}
	return name, optional
}

func encodeQueryValue(value reflect.Value) (string, bool, error) {
	switch value.Kind() {
	case reflect.String:
		text := value.String()
		return text, text == "", nil
	case reflect.Bool:
		return strconv.FormatBool(value.Bool()), false, nil
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		if value.Int() == 0 {
			return "", true, nil
		}
		return strconv.FormatInt(value.Int(), 10), false, nil
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		if value.Uint() == 0 {
			return "", true, nil
		}
		return strconv.FormatUint(value.Uint(), 10), false, nil
	case reflect.Float32, reflect.Float64:
		if value.Float() == 0 {
			return "", true, nil
		}
		return strconv.FormatFloat(value.Float(), 'f', -1, value.Type().Bits()), false, nil
	default:
		return "", false, ConfigError{Message: fmt.Sprintf("unsupported query field kind %s", value.Kind())}
	}
}

func snakeName(name string) string {
	var builder strings.Builder
	for i, r := range name {
		if i > 0 && r >= 'A' && r <= 'Z' {
			builder.WriteByte('_')
		}
		builder.WriteRune(r)
	}
	return strings.ToLower(builder.String())
}
