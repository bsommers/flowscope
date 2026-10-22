import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import javax.script.ScriptException;

public class vuln_variant_2 {
    public Object evaluateFormula(String userExpression) throws ScriptException {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");
        return runScript(engine, userExpression);
    }

    private Object runScript(ScriptEngine engine, String expression) throws ScriptException {
        // GOLD: CWE-094
        return engine.eval(expression);
    }
}
