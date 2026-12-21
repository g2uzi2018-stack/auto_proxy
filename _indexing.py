"""Port of FlClash lib/common/indexing.dart (fractional indexing) to Python."""
DIGITS = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz'
INTEGER_ZERO = 'a0'
SMALLEST_INTEGER = 'A' + '0' * 26


def _get_integer_length(head):
    if 'a' <= head <= 'z':
        return ord(head) - ord('a') + 2
    if 'A' <= head <= 'Z':
        return ord('Z') - ord(head) + 2
    raise ValueError('Invalid order key head: %s' % head)


def _validate_integer(integer):
    if len(integer) != _get_integer_length(integer[0]):
        raise ValueError('Invalid integer part of order key: %s' % integer)


def _increment_integer(x):
    _validate_integer(x)
    head = x[0]
    digs = list(x[1:])
    carry = True
    i = len(digs) - 1
    while carry and i >= 0:
        d = DIGITS.index(digs[i]) + 1
        if d == len(DIGITS):
            digs[i] = '0'
        else:
            digs[i] = DIGITS[d]
            carry = False
        i -= 1
    if carry:
        if head == 'Z':
            return 'a0'
        if head == 'z':
            return None
        h = chr(ord(head) + 1)
        if h > 'a':
            digs.append('0')
        else:
            digs.pop()
        return h + ''.join(digs)
    return head + ''.join(digs)


def _decrement_integer(x):
    _validate_integer(x)
    head = x[0]
    digs = list(x[1:])
    borrow = True
    i = len(digs) - 1
    while borrow and i >= 0:
        d = DIGITS.index(digs[i]) - 1
        if d == -1:
            digs[i] = DIGITS[-1]
        else:
            digs[i] = DIGITS[d]
            borrow = False
        i -= 1
    if borrow:
        if head == 'a':
            return 'Z' + DIGITS[-1]
        if head == 'A':
            return None
        h = chr(ord(head) - 1)
        if h < 'Z':
            digs.append(DIGITS[-1])
        else:
            digs.pop()
        return h + ''.join(digs)
    return head + ''.join(digs)


def _midpoint(a, b):
    if b is not None and a >= b:
        raise ValueError('Second order key must be greater than the first: %s, %s' % (a, b))
    if (a and a[-1] == '0') or (b is not None and b and b[-1] == '0'):
        raise ValueError('Trailing zeros are not allowed: %s, %s' % (a, b))
    if b is not None:
        n = 0
        while (a[n] if n < len(a) else '0') == b[n]:
            n += 1
            if n >= len(b):
                break
        if n > 0:
            return b[:n] + _midpoint(a[n:] if n < len(a) else '', b[n:])
    digit_a = DIGITS.index(a[0]) if a else 0
    digit_b = DIGITS.index(b[0]) if (b is not None and b) else len(DIGITS)
    if digit_b - digit_a > 1:
        mid = (digit_a + digit_b + 1) // 2
        return DIGITS[mid]
    if b is not None and len(b) > 1:
        return b[:1]
    return DIGITS[digit_a] + _midpoint(a[1:] if a else '', None)


def _get_integer_part(key):
    n = _get_integer_length(key[0])
    if n > len(key):
        raise ValueError('Invalid order key: %s' % key)
    return key[:n]


def _validate_order_key(key):
    if key == SMALLEST_INTEGER:
        raise ValueError('Invalid order key: %s' % key)
    i = _get_integer_part(key)
    f = key[len(i):]
    if f and f[-1] == '0':
        raise ValueError('Invalid order key: %s' % key)


def generate_key_between(a, b):
    if a is not None:
        _validate_order_key(a)
    if b is not None:
        _validate_order_key(b)
    if a is not None and b is not None and a >= b:
        raise ValueError('Second order key must be greater than the first: %s, %s' % (a, b))
    if a is None and b is None:
        return INTEGER_ZERO
    if a is None:
        ib = _get_integer_part(b)
        fb = b[len(ib):]
        if ib == SMALLEST_INTEGER:
            return ib + _midpoint('', fb)
        return ib if ib < b else _decrement_integer(ib)
    if b is None:
        ia = _get_integer_part(a)
        fa = a[len(ia):]
        i = _increment_integer(ia)
        return i if i is not None else ia + _midpoint(fa, None)
    ia = _get_integer_part(a)
    fa = a[len(ia):]
    ib = _get_integer_part(b)
    fb = b[len(ib):]
    if ia == ib:
        return ia + _midpoint(fa, fb)
    i = _increment_integer(ia)
    return i if (i is not None and i < b) else ia + _midpoint(fa, None)


def generate_n_keys_between(a, b, n):
    if n <= 0:
        return []
    if n == 1:
        return [generate_key_between(a, b)]
    if b is None:
        c = generate_key_between(a, b)
        result = [c]
        for _ in range(1, n):
            c = generate_key_between(c, b)
            result.append(c)
        return result
    if a is None:
        c = generate_key_between(a, b)
        result = [c]
        for _ in range(1, n):
            c = generate_key_between(a, c)
            result.append(c)
        return list(reversed(result))
    mid = n // 2
    c = generate_key_between(a, b)
    return generate_n_keys_between(a, c, mid) + [c] + generate_n_keys_between(c, b, n - mid - 1)


def generate_n_keys(n):
    return generate_n_keys_between(None, None, n)
