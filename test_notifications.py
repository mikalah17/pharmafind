from notifications import notify_stock_or_price_change

notify_stock_or_price_change(
    pharmacy_id=3,
    medicine_id=1,
    old_price=50.00,
    new_price=50.00,
    old_stock_qty=0,
    new_stock_qty=10
)