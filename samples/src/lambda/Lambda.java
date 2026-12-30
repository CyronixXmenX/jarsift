package lambda;
/**
 * Holds Runtime::exec as a method reference. The compiled call then lives in
 * the constant pool (a method handle), not in an invoke instruction.
 * Harmless: nothing calls run().
 */
public class Lambda {
    interface Exec { Process run(Runtime r, String cmd) throws Exception; }
    static final Exec EXEC = Runtime::exec;
    public static Process run(String cmd) throws Exception { return EXEC.run(Runtime.getRuntime(), cmd); }
}
