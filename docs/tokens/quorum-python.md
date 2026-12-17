    >>> [mask < 8 and mask.bit_count() >= 2 for mask in (0, 1, 3, 5, 7, 13)]
    [False, False, True, True, True, False]
