#include <test/util/setup_common.h>
#include <boost/test/unit_test.hpp>
#include <libbitcoinpqc/bitcoinpqc.h>
#include <libbitcoinpqc/ml_dsa.h>
#include <libbitcoinpqc/slh_dsa.h>
#include <random.h>
#include <cstring>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(slh_dsa_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(test_slh_dsa_keygen)
{
    std::vector<uint8_t> random_data(256);
    FastRandomContext{}.fillrand(MakeWritableByteSpan(random_data));

    std::vector<uint8_t> public_key(SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE);
    std::vector<uint8_t> secret_key(SLH_DSA_SHA2_128S_SECRET_KEY_SIZE);

    int result = slh_dsa_sha2_128s_keygen(
        public_key.data(),
        secret_key.data(),
        random_data.data(),
        random_data.size()
    );
    BOOST_REQUIRE_EQUAL(result, 0);

    const std::string test_message = "Hello, post-quantum Bitcoin!";
    std::vector<uint8_t> message_bytes(test_message.begin(), test_message.end());

    std::vector<uint8_t> signature(SLH_DSA_SHA2_128S_SIGNATURE_SIZE);
    size_t signature_length = 0;

    result = slh_dsa_sha2_128s_sign(
        signature.data(),
        &signature_length,
        message_bytes.data(),
        message_bytes.size(),
        secret_key.data()
    );
    BOOST_REQUIRE_EQUAL(result, 0);
    BOOST_CHECK_EQUAL(signature_length, size_t{SLH_DSA_SHA2_128S_SIGNATURE_SIZE});

    result = slh_dsa_sha2_128s_verify(
        signature.data(),
        signature_length,
        message_bytes.data(),
        message_bytes.size(),
        public_key.data()
    );
    BOOST_CHECK_EQUAL(result, 0);

    // Wrong message must fail
    const std::string wrong_message = "Wrong message";
    std::vector<uint8_t> wrong_message_bytes(wrong_message.begin(), wrong_message.end());
    BOOST_CHECK_NE(slh_dsa_sha2_128s_verify(
        signature.data(), signature_length,
        wrong_message_bytes.data(), wrong_message_bytes.size(),
        public_key.data()), 0);

    // Tampered signature must fail
    signature[0] ^= 0x01;
    BOOST_CHECK_NE(slh_dsa_sha2_128s_verify(
        signature.data(), signature_length,
        message_bytes.data(), message_bytes.size(),
        public_key.data()), 0);
}

BOOST_AUTO_TEST_CASE(test_slh_dsa_high_level_api)
{
    std::vector<uint8_t> random_data(256);
    FastRandomContext{}.fillrand(MakeWritableByteSpan(random_data));

    bitcoin_pqc_keypair_t keypair{};
    bitcoin_pqc_error_t result = bitcoin_pqc_keygen(
        BITCOIN_PQC_SLH_DSA_SHA2_128S,
        &keypair,
        random_data.data(),
        random_data.size()
    );
    BOOST_REQUIRE_EQUAL(result, BITCOIN_PQC_OK);
    BOOST_CHECK_EQUAL(keypair.public_key_size, size_t{SLH_DSA_SHA2_128S_PUBLIC_KEY_SIZE});
    BOOST_CHECK_EQUAL(keypair.secret_key_size, size_t{SLH_DSA_SHA2_128S_SECRET_KEY_SIZE});

    const std::string test_message = "High-level API test message";
    std::vector<uint8_t> message_bytes(test_message.begin(), test_message.end());

    bitcoin_pqc_signature_t signature{};
    result = bitcoin_pqc_sign(
        BITCOIN_PQC_SLH_DSA_SHA2_128S,
        static_cast<const uint8_t*>(keypair.secret_key),
        keypair.secret_key_size,
        message_bytes.data(),
        message_bytes.size(),
        &signature
    );
    BOOST_REQUIRE_EQUAL(result, BITCOIN_PQC_OK);
    BOOST_CHECK_EQUAL(signature.signature_size, size_t{SLH_DSA_SHA2_128S_SIGNATURE_SIZE});

    result = bitcoin_pqc_verify(
        BITCOIN_PQC_SLH_DSA_SHA2_128S,
        static_cast<const uint8_t*>(keypair.public_key),
        keypair.public_key_size,
        message_bytes.data(),
        message_bytes.size(),
        signature.signature,
        signature.signature_size
    );
    BOOST_CHECK_EQUAL(result, BITCOIN_PQC_OK);

    bitcoin_pqc_signature_free(&signature);
    bitcoin_pqc_keypair_free(&keypair);
    BOOST_CHECK(signature.signature == nullptr);
    BOOST_CHECK(keypair.public_key == nullptr);
    BOOST_CHECK(keypair.secret_key == nullptr);
}

BOOST_AUTO_TEST_CASE(test_ml_dsa_44_and_derandomize_safety)
{
    // ml_dsa_derandomize must safely ignore NULL pointers without crashing
    uint8_t seed[64];
    std::memset(seed, 0xAA, sizeof(seed));
    const uint8_t msg[4] = {1, 2, 3, 4};
    const uint8_t dummy_sk[ML_DSA_44_SECRET_KEY_SIZE] = {};
    ml_dsa_derandomize(nullptr, msg, sizeof(msg), dummy_sk);
    ml_dsa_derandomize(seed, msg, sizeof(msg), nullptr);
    ml_dsa_derandomize(seed, nullptr, sizeof(msg), dummy_sk);
    for (uint8_t b : seed) {
        BOOST_CHECK_EQUAL(b, 0xAA);
    }

    // Full ML-DSA-44 keygen / deterministic sign / verify / tamper
    std::vector<uint8_t> random_data(256);
    FastRandomContext{}.fillrand(MakeWritableByteSpan(random_data));

    bitcoin_pqc_keypair_t keypair{};
    BOOST_REQUIRE_EQUAL(bitcoin_pqc_keygen(
        BITCOIN_PQC_ML_DSA_44, &keypair, random_data.data(), random_data.size()), BITCOIN_PQC_OK);
    BOOST_CHECK_EQUAL(keypair.public_key_size, size_t{ML_DSA_44_PUBLIC_KEY_SIZE});
    BOOST_CHECK_EQUAL(keypair.secret_key_size, size_t{ML_DSA_44_SECRET_KEY_SIZE});

    bitcoin_pqc_signature_t sig1{};
    bitcoin_pqc_signature_t sig2{};
    BOOST_REQUIRE_EQUAL(bitcoin_pqc_sign(
        BITCOIN_PQC_ML_DSA_44,
        static_cast<const uint8_t*>(keypair.secret_key), keypair.secret_key_size,
        msg, sizeof(msg), &sig1), BITCOIN_PQC_OK);
    BOOST_REQUIRE_EQUAL(bitcoin_pqc_sign(
        BITCOIN_PQC_ML_DSA_44,
        static_cast<const uint8_t*>(keypair.secret_key), keypair.secret_key_size,
        msg, sizeof(msg), &sig2), BITCOIN_PQC_OK);
    BOOST_CHECK_EQUAL(sig1.signature_size, sig2.signature_size);
    BOOST_CHECK_EQUAL(std::memcmp(sig1.signature, sig2.signature, sig1.signature_size), 0);

    BOOST_CHECK_EQUAL(bitcoin_pqc_verify(
        BITCOIN_PQC_ML_DSA_44,
        static_cast<const uint8_t*>(keypair.public_key), keypair.public_key_size,
        msg, sizeof(msg), sig1.signature, sig1.signature_size), BITCOIN_PQC_OK);

    sig1.signature[0] ^= 0xFF;
    BOOST_CHECK_EQUAL(bitcoin_pqc_verify(
        BITCOIN_PQC_ML_DSA_44,
        static_cast<const uint8_t*>(keypair.public_key), keypair.public_key_size,
        msg, sizeof(msg), sig1.signature, sig1.signature_size), BITCOIN_PQC_ERROR_BAD_SIGNATURE);

    bitcoin_pqc_signature_free(&sig1);
    bitcoin_pqc_signature_free(&sig2);
    bitcoin_pqc_keypair_free(&keypair);
}

BOOST_AUTO_TEST_CASE(test_pqc_c_api_error_contract)
{
    const auto unsupported = static_cast<bitcoin_pqc_algorithm_t>(99);
    std::vector<uint8_t> entropy(256, 0x42);
    uint8_t msg[32] = {};
    uint8_t buf[64] = {};
    bitcoin_pqc_keypair_t kp{};
    bitcoin_pqc_signature_t sig{};

    // Unsupported algorithms must consistently return NOT_IMPLEMENTED
    BOOST_CHECK_EQUAL(bitcoin_pqc_keygen(unsupported, &kp, entropy.data(), entropy.size()), BITCOIN_PQC_ERROR_NOT_IMPLEMENTED);
    BOOST_CHECK_EQUAL(bitcoin_pqc_sign(unsupported, buf, sizeof(buf), msg, sizeof(msg), &sig), BITCOIN_PQC_ERROR_NOT_IMPLEMENTED);
    BOOST_CHECK_EQUAL(bitcoin_pqc_verify(unsupported, buf, sizeof(buf), msg, sizeof(msg), buf, sizeof(buf)), BITCOIN_PQC_ERROR_NOT_IMPLEMENTED);

    // NULL arguments must return BAD_ARG
    BOOST_CHECK_EQUAL(bitcoin_pqc_keygen(BITCOIN_PQC_ML_DSA_44, nullptr, entropy.data(), entropy.size()), BITCOIN_PQC_ERROR_BAD_ARG);
    BOOST_CHECK_EQUAL(bitcoin_pqc_sign(BITCOIN_PQC_ML_DSA_44, nullptr, ML_DSA_44_SECRET_KEY_SIZE, msg, sizeof(msg), &sig), BITCOIN_PQC_ERROR_BAD_ARG);
    BOOST_CHECK_EQUAL(bitcoin_pqc_verify(BITCOIN_PQC_ML_DSA_44, nullptr, ML_DSA_44_PUBLIC_KEY_SIZE, msg, sizeof(msg), buf, sizeof(buf)), BITCOIN_PQC_ERROR_BAD_ARG);

    // Schnorr round-trip and short-message rejection
    BOOST_REQUIRE_EQUAL(bitcoin_pqc_keygen(BITCOIN_PQC_SECP256K1_SCHNORR, &kp, entropy.data(), 32), BITCOIN_PQC_OK);
    BOOST_CHECK_EQUAL(bitcoin_pqc_sign(BITCOIN_PQC_SECP256K1_SCHNORR, static_cast<const uint8_t*>(kp.secret_key), kp.secret_key_size, msg, 31, &sig), BITCOIN_PQC_ERROR_BAD_ARG);
    BOOST_REQUIRE_EQUAL(bitcoin_pqc_sign(BITCOIN_PQC_SECP256K1_SCHNORR, static_cast<const uint8_t*>(kp.secret_key), kp.secret_key_size, msg, sizeof(msg), &sig), BITCOIN_PQC_OK);
    BOOST_CHECK_EQUAL(bitcoin_pqc_verify(BITCOIN_PQC_SECP256K1_SCHNORR, static_cast<const uint8_t*>(kp.public_key), kp.public_key_size, msg, sizeof(msg), sig.signature, sig.signature_size), BITCOIN_PQC_OK);

    bitcoin_pqc_signature_free(&sig);
    bitcoin_pqc_keypair_free(&kp);
}

BOOST_AUTO_TEST_SUITE_END()
