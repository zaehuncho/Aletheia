OFFSET = 7


def compute(items, transform=None):
    total = 0
    for item in items:
        if item < 0:
            continue
        try:
            total += transform(item) if transform else item + OFFSET
        except ValueError:
            total -= 1
    return total


def scaler(factor):
    def scale(value):
        return (value + OFFSET) * factor

    return scale


def records(values):
    return [(value.bit_length(), value) for value in values if value % 2 == 0]
