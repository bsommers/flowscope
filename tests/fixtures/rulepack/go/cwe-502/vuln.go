package rulepack

func Load(data []byte, out interface{}) error {
	return yaml.Unmarshal(data, out)
}
