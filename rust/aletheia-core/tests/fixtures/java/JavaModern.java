// T21-M1 fixture: constructs that need class-file versions above 8. Compiled
// at --release 17 and 21 only; javac rejects records at --release 8.

import java.util.List;

public class JavaModern {
    public record Pair(int left, int right) {
        public int sum() {
            return left + right;
        }
    }

    public sealed interface Shape permits Circle, Square {
        double area();
    }

    public record Circle(double radius) implements Shape {
        public double area() {
            return Math.PI * radius * radius;
        }
    }

    public record Square(double side) implements Shape {
        public double area() {
            return side * side;
        }
    }

    public static double shapeArea(Shape shape) {
        if (shape instanceof Circle circle) {
            return circle.area();
        }
        if (shape instanceof Square square) {
            return square.area();
        }
        return 0.0;
    }

    public static int pairSum(Pair pair) {
        return pair.sum();
    }

    public static String describe(Object value) {
        if (value instanceof String text) {
            return "string:" + text;
        }
        return "other";
    }

    public static List<Pair> pairs() {
        return List.of(new Pair(1, 2), new Pair(3, 4));
    }
}
