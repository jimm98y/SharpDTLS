#if NET
using System;
using System.Security.Cryptography;

namespace SharpDTLS.Tests
{
    /// <summary>NetTlsCrypto's AES the same as BouncyCastle's: of one block (the record number mask) and of CBC, in place too.</summary>
    [TestClass]
    public sealed class TestNetBlockCipher
    {
        [TestMethod]
        [DataRow(16, 1)]
        [DataRow(16, 4)]
        [DataRow(24, 1)]
        [DataRow(32, 1)]
        [DataRow(32, 64)]
        public void AsBouncyCastles(int keyLength, int blocks)
        {
            byte[] key = RandomNumberGenerator.GetBytes(keyLength), iv = RandomNumberGenerator.GetBytes(16), input = RandomNumberGenerator.GetBytes(16 * blocks);
            var net = new NetTlsCrypto().CreateBlockCipher(TlsBlockCipherAlgorithm.Aes, key);
            var bc = new BouncyCastleTlsCrypto().CreateBlockCipher(TlsBlockCipherAlgorithm.Aes, key);
            Assert.IsInstanceOfType<NetAesBlockCipher>(net);

            foreach (byte[] chain in new[] { iv, new byte[16] })
            {
                byte[] expected = new byte[input.Length], actual = new byte[input.Length];
                bc.EncryptCbc(chain, input, expected);
                net.EncryptCbc(chain, input, actual);
                CollectionAssert.AreEqual(expected, actual, "encrypted");

                byte[] inPlace = (byte[])input.Clone();
                net.EncryptCbc(chain, inPlace, inPlace);
                CollectionAssert.AreEqual(expected, inPlace, "encrypted in place");

                byte[] decrypted = new byte[input.Length];
                net.DecryptCbc(chain, expected, decrypted);
                CollectionAssert.AreEqual(input, decrypted, "decrypted");
                net.DecryptCbc(chain, inPlace, inPlace);
                CollectionAssert.AreEqual(input, inPlace, "decrypted in place");
            }
        }
    }
}
#endif
