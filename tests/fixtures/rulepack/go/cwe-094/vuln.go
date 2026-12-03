package rulepack

func Run(code string) (interface{}, error) {
	return expr.Eval(code)
}
