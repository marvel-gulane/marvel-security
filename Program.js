class Bakery {
  static customers() { }
  static accountants() { }

}

class Bread extends Bakery {
  static debts() { }
  static paymented() { }

}

Bakery.customers();
Bakery.accountants();
// Bread.debts(); instead Bakery.debts(N);
