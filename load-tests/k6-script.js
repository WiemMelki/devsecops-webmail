// Test de charge du Webmail : simule des utilisateurs réels
// (connexion, boîte de réception, recherche, lecture, envoi d'email)
import http from 'k6/http';
import { check, sleep } from 'k6';

const BASE = __ENV.BASE_URL || 'http://localhost:8080';

export const options = {
  stages: [
    { duration: '30s', target: 10 },  // montée à 10 utilisateurs
    { duration: '1m', target: 30 },   // montée à 30 utilisateurs
    { duration: '1m', target: 50 },   // pic à 50 utilisateurs
    { duration: '30s', target: 0 },   // descente
  ],
  thresholds: {
    http_req_duration: ['p(95)<500'], // objectif UX : 95 % des requêtes < 500 ms
    http_req_failed: ['rate<0.01'],   // moins de 1 % d'erreurs
  },
};

function csrf(res) {
  return res.html().find('input[name=csrf_token]').attr('value');
}

export default function () {
  // 1. Connexion
  let res = http.get(`${BASE}/login`);
  check(res, { 'page de connexion OK': (r) => r.status === 200 });
  res = http.post(`${BASE}/login`, {
    username: 'alice', password: 'webmail123', csrf_token: csrf(res),
  });
  check(res, { 'connexion réussie': (r) => r.status === 200 && r.body.includes('réception') });
  sleep(1);

  // 2. Recherche et lecture
  res = http.get(`${BASE}/search?q=Grafana`);
  check(res, { 'recherche OK': (r) => r.status === 200 });
  res = http.get(`${BASE}/message/1`);
  check(res, { 'lecture OK': (r) => r.status === 200 });
  sleep(1);

  // 3. Envoi d'un email
  res = http.get(`${BASE}/compose`);
  res = http.post(`${BASE}/compose`, {
    recipient: 'bob', subject: `Test de charge VU ${__VU}`,
    body: 'Message généré par k6', csrf_token: csrf(res),
  });
  check(res, { 'envoi OK': (r) => r.status === 200 });
  sleep(1);
}