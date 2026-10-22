import javax.script.ScriptEngine;
import javax.script.ScriptEngineManager;
import javax.script.ScriptException;

public class vuln_variant_1 {
    public Object evaluateFormula(String userExpression) throws ScriptException {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("nashorn");
        // GOLD: CWE-094
        return engine.eval(userExpression);
    }
}
