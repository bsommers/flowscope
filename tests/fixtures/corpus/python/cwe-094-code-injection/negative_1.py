def evaluate_formula(operation_name, a, b):
    if operation_name == "add":
        return a + b
    if operation_name == "subtract":
        return a - b
    if operation_name == "multiply":
        return a * b
    raise ValueError(f"unsupported operation: {operation_name}")
