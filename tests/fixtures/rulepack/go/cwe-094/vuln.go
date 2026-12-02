package rulepack

func run(code string) (interface{}, error) {
	return expr.Eval(code)
}
