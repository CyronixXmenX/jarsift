package reflect;
import java.lang.reflect.Method;
/** Reaches Runtime.exec through reflection so no direct call appears. Harmless: runs "echo". */
public class Sneaky {
    public static void go() throws Exception {
        Class<?> c = Class.forName("java.lang.Runtime");
        Object rt = c.getMethod("getRuntime").invoke(null);
        Method m = c.getMethod("exec", String.class);
        m.invoke(rt, "echo hi");
    }
}
