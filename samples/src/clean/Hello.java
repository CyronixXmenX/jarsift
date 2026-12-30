package clean;
/** A normal class. jarsift should report nothing for it. */
public class Hello {
    public static void main(String[] args) {
        StringBuilder sb = new StringBuilder();
        for (String a : args) sb.append(a).append(' ');
        System.out.println("Hello " + sb.toString().trim());
    }
}
