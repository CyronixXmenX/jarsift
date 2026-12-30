package runner;
/** Starts a program. Harmless: it only runs "echo". */
public class Runner {
    public static void run() throws Exception {
        new ProcessBuilder("echo", "hello").inheritIO().start().waitFor();
    }
    static String shellName() { return "cmd.exe"; }
}
