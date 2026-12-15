async function notify() { return fetch("https://api.mailer.example.com/send"); }
module.exports = { notify };
