# LAB 15 : Analyse Dynamique Android - Inspection TLS/HTTPS et Gestion du SSL Pinning

**Cours : Sécurité des applications mobiles**

---

## Objectifs du lab

- Installer et vérifier Frida côté PC et `frida-server` sur Android
- Mettre en place un proxy (Burp Suite ou mitmproxy) et un certificat CA sur l'appareil
- Neutraliser l'SSL pinning via hooks Java (TrustManager/Conscrypt/OkHttp/WebView)
- Diagnostiquer et compléter le bypass si le pinning est natif (BoringSSL/OpenSSL)
- Valider en capturant le trafic HTTPS déchiffré

---

## Prérequis

- Python 3.8+ et pip
- ADB (Android Platform Tools) : [Télécharger](https://developer.android.com/tools/releases/platform-tools)
- Frida côté PC ; `frida-server` sur l'appareil (même version)
- Appareil Android 8+ avec **Débogage USB** activé
- Proxy TLS (Burp Suite Community/Pro ou mitmproxy) installé sur le PC

**Vérifications rapides :**
```bash
python --version
pip --version
adb version
```

---

## Étape 1 — Installer Frida (PC) et démarrer frida-server (Android)

### 1.1 Installer Frida côté PC

```bash
python -m pip install --upgrade frida frida-tools

# Vérification
frida --version
python -c "import frida; print(frida.__version__)"
```

### 1.2 Préparer ADB et l'appareil

Sur l'appareil : Options développeur → activer **Débogage USB**. Branchez en USB, acceptez l'empreinte de débogage.

```bash
adb devices
```

### 1.3 Déployer et lancer frida-server

Identifier l'architecture CPU :
```bash
adb shell getprop ro.product.cpu.abi
```

Téléchargez sur [GitHub Frida releases](https://github.com/frida/frida/releases) le `frida-server-<version>-android-<arch>.xz` correspondant à `frida --version`. Décompressez (7-Zip sous Windows), puis :

```bash
adb push frida-server /data/local/tmp/
adb shell chmod 755 /data/local/tmp/frida-server
adb shell "/data/local/tmp/frida-server -l 0.0.0.0"
```

Optionnel (redirection des ports) :
```bash
adb forward tcp:27042 tcp:27042
adb forward tcp:27043 tcp:27043
```

Vérifier :
```bash
frida-ps -Uai
```

---

## Étape 2 — Mettre en place le proxy et le certificat CA

### 2.1 Lancer le proxy sur le PC

- **Burp Suite** : Proxy → Intercept ON/OFF (ex : `127.0.0.1:8080`)
- **mitmproxy** : `mitmproxy -p 8080`

### 2.2 Installer la CA proxy sur l'appareil

Depuis le navigateur du téléphone :
- Burp : `http://burp`
- mitmproxy : `http://mitm.it`

Téléchargez le certificat et installez-le comme **certificat CA utilisateur**.

> **Note :** Sur Android 7+, les applications peuvent ignorer les CA utilisateur si elles utilisent `Network Security Config` ; d'où l'intérêt des hooks TrustManager/Conscrypt.

### 2.3 Rediriger le trafic de l'appareil vers le proxy

**Méthode A (Wi-Fi)** : Configurez un proxy Wi-Fi sur le téléphone (même réseau que le PC).

**Méthode B (USB - recommandée)** :
```bash
adb reverse tcp:8080 tcp:8080
```
Puis configurez le proxy de l'application (si possible).

**Validation** : Naviguez vers un site HTTPS depuis le téléphone et vérifiez que le proxy voit les requêtes (des erreurs SSL apparaîtront tant que le bypass n'est pas actif).

---

## Étape 3 — Lancer l'app cible sous Frida

Identifier le package de l'application :
```bash
frida-ps -Uai
```

**Deux modes :**

- **Spawn** (injection très tôt - recommandé) :
  ```bash
  frida -U -f com.example.app -l sslpin_bypass_universal.js --no-pause
  ```

- **Attach** (s'attacher à une app déjà ouverte) :
  ```bash
  frida -U -n "NomDuProcessus" -l sslpin_bypass_universal.js
  ```

> Si l'application effectue le pinning très tôt, préférez le **spawn**.

---

## Étape 4 — Script « universel » Java pour bypass SSL pinning

Créez `sslpin_bypass_universal.js` avec le contenu suivant. Il couvre : SSLContext.init, X509TrustManager, Conscrypt, OkHttp CertificatePinner, et WebView.

```javascript
// sslpin_bypass_universal.js
Java.perform(function(){
  const ArrayList = Java.use('java.util.ArrayList');
  function ok(tag){ console.log('[+] SSL bypass:', tag); }

  // 1) SSLContext.init — injecter un TrustManager permissif
  try{
    const SSLContext = Java.use('javax.net.ssl.SSLContext');
    SSLContext.init.overload('[Ljavax.net.ssl.KeyManager;','[Ljavax.net.ssl.TrustManager;','java.security.SecureRandom')
      .implementation = function(km, tm, sr){
        let useTm = tm;
        try {
          if (!tm || tm.length === 0){
            const X509TM = Java.registerClass({
              name: 'com.frida.FriendlyTM',
              implements: [Java.use('javax.net.ssl.X509TrustManager')],
              methods: {
                checkClientTrusted: function(chain, authType){},
                checkServerTrusted: function(chain, authType){},
                getAcceptedIssuers: function(){ return Java.array('java.security.cert.X509Certificate', []); }
              }
            });
            const TMArr = Java.use('[Ljavax.net.ssl.TrustManager;');
            const arr = TMArr.$new(1); arr[0] = X509TM.$new(); useTm = arr;
            ok('Injected permissive TrustManager');
          }
        } catch(e){}
        return this.init(km, useTm, sr);
      };
    ok('SSLContext.init patched');
  }catch(e){ console.log('[-] SSLContext.init patch failed:', e.message); }

  // 2) Patch des implémentations X509TrustManager
  try{
    Java.enumerateLoadedClasses({
      onMatch: function(name){
        const low = name.toLowerCase();
        if (low.includes('trust') || low.includes('pin')){
          try{
            const K = Java.use(name);
            ['checkServerTrusted','checkClientTrusted'].forEach(m => {
              if (K[m]) K[m].overloads.forEach(ov => {
                ov.implementation = function(){ ok(name+'.'+m+' -> allow'); return null; };
              });
            });
          }catch(_){ }
        }
      }, onComplete: function(){ ok('X509TrustManager patches attempted'); }
    });
  }catch(e){ console.log('[-] enumerateLoadedClasses failed:', e.message); }

  // 3) Conscrypt TrustManagerImpl (Android 7+)
  ['com.android.org.conscrypt.TrustManagerImpl','org.conscrypt.TrustManagerImpl'].forEach(cls => {
    try{
      const TMI = Java.use(cls);
      ['checkTrusted','verifyChain','checkServerTrusted'].forEach(m => {
        if (TMI[m]) TMI[m].overloads.forEach(ov => {
          ov.implementation = function(){ ok(cls+'.'+m+' -> allow');
            try { return ov.apply(this, arguments); } catch(e){ try { return ArrayList.$new(); } catch(_){ return null; } }
          };
        });
      });
      ok(cls+' patched');
    }catch(e){}
  });

  // 4) OkHttp 3/4 CertificatePinner
  try{
    const CP = Java.use('okhttp3.CertificatePinner');
    if (CP.check) CP.check.overloads.forEach(ov => {
      ov.implementation = function(){ ok('okhttp3.CertificatePinner.check skip'); return; };
    });
  }catch(e){}

  // 5) WebView: ignorer les erreurs SSL
  try{
    const WVC = Java.use('android.webkit.WebViewClient');
    if (WVC.onReceivedSslError) WVC.onReceivedSslError.implementation = function(view, handler, error){ ok('WebView onReceivedSslError -> proceed'); handler.proceed(); };
  }catch(e){}

  console.log('[+] Universal SSL pinning bypass installed');
});
```

**Exécution :**
```bash
frida -U -f com.example.app -l sslpin_bypass_universal.js --no-pause
```

**Attendu :** Votre proxy commence à voir les requêtes HTTPS en clair (si la CA est installée), les logs Frida affichent `[+] SSL bypass:` lors des connexions.

---

## Étape 5 — Variantes et cibles spécifiques

### 5.1 OkHttp/Retrofit uniquement
Le bloc `CertificatePinner.check` suffit. Si l'application utilise une version ombrée, trouvez le nom réel :
```javascript
Java.enumerateLoadedClasses({
  onMatch: function(n){ 
    if (n.toLowerCase().includes('okhttp')) console.log(n); 
  }
});
```

### 5.2 Conscrypt moderne uniquement
Sur Android récents, `TrustManagerImpl` est souvent le goulot d'étranglement. Le patch des méthodes `checkTrusted`/`verifyChain` est généralement suffisant.

### 5.3 WebView embarquée
`onReceivedSslError` couvrira la plupart des cas de navigation.

---

## Étape 6 — Cas avancé : pinning natif (BoringSSL/OpenSSL)

Si, malgré le script Java, aucune requête n'apparaît dans le proxy, l'application peut faire le pinning dans une lib native.

### 6.1 Découverte des symboles natifs
```bash
frida-trace -U -i SSL_* -i X509_* com.example.app
```
Observez si `SSL_get_verify_result`, `X509_verify_cert`, `SSL_set_custom_verify` apparaissent.

### 6.2 Hook minimal pour BoringSSL/OpenSSL
Créez `sslpin_bypass_native.js` :

```javascript
// sslpin_bypass_native.js
function hook(name, lib){
  const addr = Module.findExportByName(lib || null, name);
  if (!addr) return console.log('[*] no', name);
  Interceptor.attach(addr, {
    onLeave(rv){
      if (name === 'SSL_get_verify_result'){
        console.log('[+] SSL_get_verify_result -> X509_V_OK');
        rv.replace(ptr(0)); // 0 = X509_V_OK
      }
    }
  });
  console.log('[+] Hooked', name);
}

hook('SSL_get_verify_result', 'libssl.so');
```

**Exécution combinée :**
```bash
frida -U -f com.example.app -l sslpin_bypass_universal.js -l sslpin_bypass_native.js --no-pause
```

## Références

- [Frida Documentation](https://frida.re/docs/)
- [Burp Suite Mobile Testing](https://portswigger.net/burp/documentation/desktop/mobile-testing)
- [mitmproxy](https://mitmproxy.org/)
- [OWASP Mobile Security Testing Guide (MSTG)](https://owasp.org/www-project-mobile-security-testing-guide/)

---
```

Ce README est maintenant prêt à être utilisé pour votre laboratoire. Il contient toutes les étapes, les scripts nécessaires et les conseils de dépannage.
