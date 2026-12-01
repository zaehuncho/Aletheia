// T21-M1 fixture: a known-source class compiled at --release 8, 17, and 21.
// The generator compiles this file with -g and compares the Rust listing with
// javap. Nothing here is executed by the analysis; it is only compiled.

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.function.Function;
import java.util.function.Supplier;

public class JavaBasic implements Greeter, Runnable {
    public static final int ANSWER = 42;
    public static final long BIG = 1234567890123L;
    public static final float RATIO = 1.5f;
    public static final double PRECISE = 2.25d;
    public static final String NAME = "java_basic";

    private final List<String> items = new ArrayList<String>();
    private int counter;

    static {
        System.out.println("static init");
    }

    public JavaBasic() {
    }

    public JavaBasic(int start) {
        this.counter = start;
    }

    @interface First { Second value(); }
    @interface Second { Third[] value(); }
    @interface Third { Fourth[] value(); }
    @interface Fourth { int value(); }

    @First(@Second({@Third({@Fourth(5)})}))
    public int add(int a, int b) {
        return a + b;
    }

    public int subtract(int a, int b) {
        return a - b;
    }

    public int multiply(int a, int b) {
        return a * b;
    }

    public int divide(int a, int b) {
        try {
            return a / b;
        } catch (ArithmeticException error) {
            return 0;
        }
    }

    public int max(int a, int b) {
        return a > b ? a : b;
    }

    public int abs(int value) {
        return value < 0 ? -value : value;
    }

    public int sum(int... values) {
        int total = 0;
        for (int value : values) {
            total += value;
        }
        return total;
    }

    public int countUp(int limit) {
        int total = 0;
        for (int index = 0; index < limit; index++) {
            total += index;
        }
        return total;
    }

    public int stringSwitch(String key) {
        switch (key) {
            case "alpha":
                return 1;
            case "beta":
                return 2;
            case "gamma":
                return 3;
            default:
                return 0;
        }
    }

    public int intSwitch(int key) {
        switch (key) {
            case 0:
                return 10;
            case 1:
                return 20;
            case 2:
                return 30;
            default:
                return 40;
        }
    }

    public int lookupSwitch(int key) {
        switch (key) {
            case 1:
                return 100;
            case 100:
                return 200;
            case 10000:
                return 300;
            default:
                return 400;
        }
    }

    public int parse(String text) {
        try {
            return Integer.parseInt(text);
        } catch (NumberFormatException error) {
            return -1;
        } finally {
            counter++;
        }
    }

    public int nested(String text) {
        try {
            try {
                return Integer.parseInt(text);
            } catch (NumberFormatException inner) {
                return -2;
            }
        } finally {
            counter++;
        }
    }

    public int[] makeArray() {
        return new int[3];
    }

    public String[] makeStrings() {
        return new String[2];
    }

    public int[][] makeMatrix() {
        return new int[2][3];
    }

    public String greet(String who) {
        return "hello, " + who;
    }

    public String polite(String who) {
        return Greeter.super.polite(who);
    }

    public Supplier<String> lambda() {
        return () -> "lambda:" + counter;
    }

    public Function<Integer, Integer> function() {
        return value -> value * 2;
    }

    public Runnable anonymous() {
        return new Runnable() {
            public void run() {
                counter++;
            }
        };
    }

    public Runnable methodReference() {
        return this::run;
    }

    public void run() {
        counter++;
    }

    public Box<String> genericBox(String value) {
        return new Box<String>(value);
    }

    public <T> T identity(T value) {
        return value;
    }

    public <T extends Number> double doubleValue(T value) {
        return value.doubleValue();
    }

    public long longMath(long a, long b) {
        return a * b + BIG;
    }

    public double doubleMath(double a, double b) {
        return a * b + PRECISE;
    }

    public float floatMath(float a, float b) {
        return a * b + RATIO;
    }

    public int compare(long a, long b) {
        if (a < b) {
            return -1;
        }
        return a > b ? 1 : 0;
    }

    public char charMath(char value) {
        return (char) (value + 1);
    }

    public String castAndInstanceof(Object value) {
        if (value instanceof String) {
            return (String) value;
        }
        return NAME;
    }

    public synchronized int synchronizedMethod() {
        return counter++;
    }

    public int arrayLoop(int[] values) {
        int total = 0;
        for (int value : values) {
            total += value;
        }
        return total;
    }

    public String stringBuilderLoop(int count) {
        StringBuilder builder = new StringBuilder();
        for (int index = 0; index < count; index++) {
            builder.append(index);
        }
        return builder.toString();
    }

    public int recursive(int value) {
        if (value <= 1) {
            return 1;
        }
        return value * recursive(value - 1);
    }

    public static int staticHelper(int value) {
        return value + ANSWER;
    }

    public int innerUsage() {
        Counter inner = new Counter();
        return inner.next() + inner.next();
    }

    public int enumUsage() {
        Color color = Color.GREEN;
        return color.code().length() + Color.values().length;
    }

    public void thrower() throws IOException {
        throw new IOException("no");
    }

    public int finallyReturn(int value) {
        try {
            return value;
        } finally {
            counter += value;
        }
    }

    public List<String> listDispatch(List<String> input) {
        List<String> copy = new ArrayList<String>();
        for (String item : input) {
            copy.add(item);
        }
        return copy;
    }

    public int constants() {
        return ANSWER + (int) BIG + (int) RATIO + (int) PRECISE;
    }

    public void empty() {
    }

    class Counter {
        int next() {
            return ++counter;
        }
    }

    static class Point {
        private final int x;
        private final int y;

        Point(int x, int y) {
            this.x = x;
            this.y = y;
        }

        int sum() {
            return x + y;
        }
    }

    enum Color {
        RED("r"),
        GREEN("g"),
        BLUE("b");

        private final String code;

        Color(String code) {
            this.code = code;
        }

        String code() {
            return code;
        }

        static Color first() {
            return RED;
        }
    }
}

interface Greeter {
    String GREETING = "greeter";

    String greet(String who);

    default String polite(String who) {
        return "hello, " + who + "!";
    }

    static String shout(String who) {
        return who.toUpperCase();
    }
}

class Box<T> {
    private T value;

    Box(T value) {
        this.value = value;
    }

    T get() {
        return value;
    }

    void set(T value) {
        this.value = value;
    }

    <R> R map(Function<T, R> function) {
        return function.apply(value);
    }
}
