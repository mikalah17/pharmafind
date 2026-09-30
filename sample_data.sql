INSERT INTO medicines (medicine_id, name, generic_name, description, is_prescription) VALUES
(1, 'Biogesic 500mg', 'Paracetamol', 'Pain reliever and fever reducer', 0),
(2, 'Neozep Forte', 'Phenylephrine / Chlorphenamine / Paracetamol', 'Relief for colds and stuffy nose', 0),
(3, 'Advil 200mg', 'Ibuprofen', 'Anti-inflammatory pain reliever', 0),
(4, 'Loperamide 2mg', 'Loperamide', 'Anti-diarrheal', 0),
(5, 'Cetirizine 10mg', 'Cetirizine', 'Antihistamine for allergies', 0),
(6, 'Amoxicillin 500mg', 'Amoxicillin', 'Antibiotic', 1),
(7, 'Losartan 50mg', 'Losartan', 'Blood pressure medication', 1),
(8, 'Metformin 500mg', 'Metformin', 'Diabetes medication', 1);

INSERT INTO pharmacies
(pharmacy_id, name, address, latitude, longitude, opening_time, closing_time, contact_number,
 is_verified, is_deleted, fda_license_number, description, is_24h, has_delivery,
 senior_discount, pwd_discount, payment_methods) VALUES
(1, 'Sample Botica Central', '123 Sample St, Manila', 14.599500, 120.984200, '08:00:00', '20:00:00', '02-8000-0001',
 1, 0, 'TEST-0001', 'Fake pharmacy for testing.', 0, 1, 1, 1, 'Cash, GCash'),
(2, 'Test Drugstore QC', '45 Example Ave, Quezon City', 14.676000, 121.043700, '07:00:00', '22:00:00', '02-8000-0002',
 1, 0, 'TEST-0002', 'Fake pharmacy for testing.', 0, 0, 1, 1, 'Cash'),
(3, 'Demo Pharmacy 24/7', '7 Demo Rd, Makati', 14.554700, 121.024400, NULL, NULL, '02-8000-0003',
 1, 0, 'TEST-0003', 'Fake 24-hour pharmacy for testing.', 1, 1, 1, 1, 'Cash, GCash, Card'),
(4, 'Sample Health Pasig', '9 Test Blvd, Pasig', 14.576400, 121.085100, '09:00:00', '18:00:00', '02-8000-0004',
 1, 0, 'TEST-0004', 'Fake pharmacy for testing.', 0, 0, 0, 0, 'Cash');

INSERT INTO pharmacy_medicines (pharmacy_id, medicine_id, price, stock_qty) VALUES
(1, 1, 4.50, 120), (1, 2, 9.00, 60),  (1, 3, 12.00, 0),  (1, 5, 15.00, 40),
(2, 1, 5.00, 80),  (2, 4, 10.00, 25), (2, 6, 18.00, 30), (2, 7, 8.50, 50),
(3, 1, 5.50, 200), (3, 2, 9.50, 0),   (3, 3, 13.00, 35), (3, 8, 6.00, 90),
(4, 3, 11.50, 15), (4, 5, 14.00, 0),  (4, 7, 9.00, 45),  (4, 8, 6.50, 70);