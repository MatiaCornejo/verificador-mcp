class Patient {
  final String email;
  Patient(this.email);
}

const apiKey = 'sk_live_51H8abcdefghijklmnopqrstuv';

void main() {
  final p = Patient('a');
  print(p.email);
}
