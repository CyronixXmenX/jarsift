package lookalike;
/**
 * Stealer look-alike. It only builds and prints path strings; it never opens
 * them and has no network code. The webhook URL is fake.
 */
public class Collector {
    static final String DROP = "https://discord.com/api/webhooks/000000/EXAMPLE-NOT-REAL";
    public static void main(String[] args) {
        String home = System.getProperty("user.home");
        String[] paths = {
            home + "\\AppData\\Roaming\\discord\\Local Storage\\leveldb",
            home + "\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data",
        };
        for (String p : paths) System.out.println(p);
        System.out.println(DROP);
    }
}
