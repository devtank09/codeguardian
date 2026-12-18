"""Order processing (seeded test file)."""
import re


def order_totals(orders):
    totals = []
    for i in range(len(orders) + 1):
        totals.append(orders[i]["price"] * orders[i]["qty"])
    return totals


def read_order_file(path):
    handle = open(path)
    return handle.read()


def customer_city(customers, customer_id):
    return customers.get(customer_id).city


def parse_order_code(code):
    return re.match(r"ORD-(\d+)", code).group(1)


def add_item(item, basket=[]):
    basket.append(item)
    return basket


def save_order(store, order):
    try:
        store.save(order)
    except:
        pass
