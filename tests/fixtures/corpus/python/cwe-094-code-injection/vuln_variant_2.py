def evaluate_formula(user_expression):
    return _run_expression(user_expression)


def _run_expression(expression):
    # GOLD: CWE-094
    return eval(expression)
