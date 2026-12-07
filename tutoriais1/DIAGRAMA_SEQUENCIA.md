# Diagrama de Sequência — Mensageria Segura Multi-Cliente (E2E)

> Referência detalhada linha por linha no código: [MAPA_FLUXO_NO_CODIGO.txt](MAPA_FLUXO_NO_CODIGO.txt)

```mermaid
sequenceDiagram
    autonumber
    participant A as Cliente A (Client / PeerState)
    participant S as Servidor (Server / ClientConnection)
    participant B as Cliente B (Client / PeerState)

    Note over A,B: FASE 0 — Inicialização
    Note over S: Server.main() -> CertUtil.loadServerIdentity(server.p12)<br/>Server.start() -> ServerSocket + virtual threads
    Note over A: Client.main() -> CertUtil.loadPinnedCertificate(server.crt)<br/>new Client() -> ClientId.random() + X25519Util.generateKeyPair()

    Note over A,S: FASE 1 — Handshake Autenticado (Cliente A <-> Servidor)
    A->>S: 0x01 HELLO [client_id_A (16B) | pk_A (32B raw)]<br/>ClientHandshake.perform() -> Messages.packHello()
    Note over S: ServerHandshake.perform():<br/>1. Valida pk_A (X25519Util.fromRawPublicKey)<br/>2. Gera salt_A (16B) + par efêmero (sk_S, pk_S)<br/>3. Z_ctrl = ECDH(sk_S, pk_A) -> Key_S2C_A = HKDF(salt_A, Z_ctrl, "S2C")<br/>4. wipe(Z_ctrl) e descarta sk_S (Forward Secrecy)<br/>5. H = SHA256(pk_S|pk_A|id_A|salt_A) -> sig = RsaPss.sign(sk_RSA, H)
    S-->>A: 0x02 HELLO_REPLY [pk_S | salt_A | sig | server.crt]<br/>ServerHandshake.perform() -> Messages.packHelloReply()
    Note over A: ClientHandshake.perform():<br/>1. Pinning (D7): CertUtil.verifyPinnedCertificate() em tempo constante<br/>2. Recalcula H e chama RsaPss.verify(pk_RSA, H, sig)<br/>3. Z_ctrl = ECDH(sk_A, pk_S) -> Key_S2C_A = HKDF(salt_A, Z_ctrl, "S2C")<br/>4. wipe(Z_ctrl) e inicia virtual thread Client.readLoop()

    Note over A,B: FASE 2 — Registro e Descoberta de Peers (Canal 0x03 CONTROL cifrado c/ Key_S2C)
    Note over S: ClientConnection.run():<br/>- Checa Semaphore (MAX_CLIENTS=64)<br/>- SessionRegistry.register() (putIfAbsent, bloqueia ID duplicado D4)
    S-->>A: 0x03 CONTROL (seq=0): REGISTER_OK — Session.sendControl()
    S-->>A: 0x03 CONTROL (seq=1): PEER_LIST [] — Session.sendControl()
    Note over S,B: Cliente B conecta e executa a mesma FASE 1 (obtendo Key_S2C_B e salt_B)
    S-->>B: 0x03 CONTROL (seq=0): REGISTER_OK
    S-->>B: 0x03 CONTROL (seq=1): PEER_LIST [PeerInfo(id_A, pk_A, salt_A)]
    S-->>A: 0x03 CONTROL (seq=2): PEER_JOINED [PeerInfo(id_B, pk_B, salt_B)]

    Note over A,B: FASE 3 — Derivação Local das Chaves E2E (SOMENTE nos Clientes — Servidor não participa)
    Note over A: Client.processControlFrame() -> PeerTable.upsertPeer() -> PeerState.derive():<br/>- Menor ID = A, Maior ID = B (ClientId.compareTo unsigned)<br/>- salt_par = salt_A (D2) | Z_AB = ECDH(sk_A, pk_B)<br/>- PRK = Hkdf.extract(salt_par, Z_AB)<br/>- Key_A2B / Key_B2A = Hkdf.expand(PRK, "A2B"/"B2A", 16)<br/>- keySend=Key_A2B, keyRecv=Key_B2A, ivBaseSend=random(4B)<br/>- Bytes.wipe(Z_AB, PRK)
    Note over B: Client.processControlFrame() -> PeerTable.upsertPeer() -> PeerState.derive():<br/>- Mesmo A/B e mesmo salt_par = salt_A (D2)<br/>- Z_AB = ECDH(sk_B, pk_A) (idêntico ao de A)<br/>- Deriva mesmas Key_A2B e Key_B2A<br/>- keySend=Key_B2A, keyRecv=Key_A2B, ivBaseSend=random(4B)<br/>- Bytes.wipe(Z_AB, PRK)

    Note over A,B: FASE 4 — Envio e Recebimento de Mensagem E2E (0x04 E2E)
    Note over A: Cli (/msg) -> Client.sendMessage() -> PeerState.sealMessage():<br/>- nonce = ivBaseSend_A | seqSend (0)<br/>- AAD = id_A | id_B | seqSend (0)<br/>- ct+tag = AesGcm.encrypt(keySend, nonce, AAD, plaintext)<br/>- Incrementa seqSend para 1
    A->>S: 0x04 E2E [nonce | id_A | id_B | seq=0 | ct+tag]
    Note over S: ClientConnection.readLoop():<br/>1. Framing.readFrame() (valida len <= 8192 antes de alocar)<br/>2. Anti-spoof: sender_id == session.clientId<br/>3. Busca destino em SessionRegistry.get(id_B)<br/>4. RELAY CEGO: Session.forwardE2ePayload() sem decifrar nem alterar
    S->>B: 0x04 E2E [bytes idênticos recebidos de A]
    Note over B: Client.processE2eFrame() -> PeerState.openMessage():<br/>1. Confere sender_id, recipient_id e nonceSeqNo == seqNo<br/>2. Anti-replay: seqNo (0) > seqRecv (-1)<br/>3. Confere/aprende ivBaseRecv em tempo constante (D3)<br/>4. AesGcm.decrypt(keyRecv, nonce, AAD, ct+tag)<br/>5. SOMENTE se tag GCM passar: fixa ivBaseRecv e seqRecv = 0<br/>6. Cli exibe mensagem e Bytes.wipe(plaintext)

    Note over A,B: FASE 5 — Desconexão e Limpeza da Memória
    Note over A: Cli (/quit) -> Client.close():<br/>peerTable.clearAndWipeAll() + Bytes.wipe(keyCtrl, saltSrv)
    A-xS: Fecha socket TCP (EOF limpo)
    Note over S: ClientConnection.run() (finally):<br/>registry.removeIfSame() + clientSlots.release() + session.closeAndWipe()
    S-->>B: 0x03 CONTROL: PEER_LEFT(id_A)
    Note over B: PeerTable.removePeer(id_A) -> PeerState.wipe() (zera chaves E2E)
```
