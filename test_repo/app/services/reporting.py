"""Reporting module (seeded test file with code smells)."""
import os
import sys
from collections import *

counter = 0


def build_report(a, b, c, d, e, f, g, h):
    return [a, b, c, d, e, f, g, h]


def increment():
    global counter
    counter += 1
    return counter


def classify(value):
    if value is not None:
        if value > 0:
            if value > 10:
                if value > 100:
                    if value > 1000:
                        return "huge"
    return "small"


def X(data):
    return data


def is_missing(value):
    return value == None


def summarize(items):
    unused_total = 0
    return len(items)


def first_item(items):
    return items[0]
    print("unreachable")


def score_a(rows):
    result = 0
    for row in rows:
        if row > 0:
            result += row * 2
        else:
            result -= 1
    return result


def score_b(rows):
    result = 0
    for row in rows:
        if row > 0:
            result += row * 2
        else:
            result -= 1
    return result


def grade(score):
    # TODO: replace this ladder with a lookup table
    if score > 90:
        return "A"
    elif score > 80:
        return "B"
    elif score > 70:
        return "C"
    elif score > 60:
        return "D"
    elif score > 50:
        return "E"
    elif score > 40:
        return "F"
    elif score > 30:
        return "G"
    elif score > 20:
        return "H"
    elif score > 10:
        return "I"
    elif score > 5:
        return "J"
    return "K"
