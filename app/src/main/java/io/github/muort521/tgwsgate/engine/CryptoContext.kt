package io.github.muort521.tgwsgate.engine

/**
 * Re-encryption context between the Telegram client's MTProxy stream and the
 * upstream obfuscated2 stream (same math as tg-ws-proxy `_build_crypto_ctx`).
 *
 *  client -> proxy : decrypt with cltDec  (SHA256(prekey+secret), skip 64)
 *  proxy  -> DC    : encrypt with tgEnc   (relayInit key/iv, skip 64)
 *  DC     -> proxy : decrypt with tgDec   (reversed relayInit key/iv)
 *  proxy  -> client: encrypt with cltEnc  (SHA256(reversed handshake + secret))
 */
class CryptoContext(handshake: ByteArray, secret: ByteArray, relayInit: ByteArray) {
    val cltDec: AesCtr
    val cltEnc: AesCtr
    val tgEnc: AesCtr
    val tgDec: AesCtr

    init {
        require(handshake.size >= 64 && relayInit.size >= 64) { "bad handshake or relay init" }

        val decPrekey = handshake.copyOfRange(MtHandshake.SKIP_LEN, MtHandshake.SKIP_LEN + MtHandshake.PREKEY_LEN)
        val decIv = handshake.copyOfRange(
            MtHandshake.SKIP_LEN + MtHandshake.PREKEY_LEN,
            MtHandshake.SKIP_LEN + MtHandshake.PREKEY_LEN + MtHandshake.IV_LEN
        )
        cltDec = AesCtr(MtHandshake.sha256(decPrekey, secret), decIv)
        cltDec.skip(64)

        val rev = handshake.copyOfRange(MtHandshake.SKIP_LEN, MtHandshake.SKIP_LEN + MtHandshake.PREKEY_LEN + MtHandshake.IV_LEN)
            .reversedArray()
        cltEnc = AesCtr(MtHandshake.sha256(rev.copyOfRange(0, 32), secret), rev.copyOfRange(32, 48))

        tgEnc = AesCtr(
            relayInit.copyOfRange(8, 40),
            relayInit.copyOfRange(40, 56)
        )
        tgEnc.skip(64)

        val revRelay = relayInit.copyOfRange(8, 56).reversedArray()
        tgDec = AesCtr(revRelay.copyOfRange(0, 32), revRelay.copyOfRange(32, 48))
    }
}
