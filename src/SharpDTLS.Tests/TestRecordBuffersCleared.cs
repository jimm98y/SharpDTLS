// SharpDTLS
// Copyright (C) 2025 Lukas Volf
//
// Permission is hereby granted, free of charge, to any person obtaining a copy
// of this software and associated documentation files (the "Software"), to deal
// in the Software without restriction, including without limitation the rights
// to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
// copies of the Software, and to permit persons to whom the Software is
// furnished to do so, subject to the following conditions:
//
// The above copyright notice and this permission notice shall be included in
// all copies or substantial portions of the Software.
//
// THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
// IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
// FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
// AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
// LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
// OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
// SOFTWARE.

#if NET
using SharpDTLS.UDP;
using System;
using System.Collections.Generic;
using System.Net;

namespace SharpDTLS.Tests
{
    /// <summary>
    /// No plaintext waits in the record buffers' pool: the protected records sent go back to it as they are, the plaintext
    /// received cleared.
    /// </summary>
    [TestClass]
    [DoNotParallelize]
    public sealed class TestRecordBuffersCleared
    {
        private const byte Marker = 0xA5;

        // Datagrams handed over on the sending thread, so a send has been received, echoed and delivered as it returns.
        private sealed class Pair : IServerTransport, IClientTransport
        {
            private static readonly EndPoint Client = IPEndPoint.Parse("127.0.0.1:50000");
            private DatagramHandler _toServer, _toClient;

            event DatagramHandler IServerTransport.OnDataReceived { add => _toServer += value; remove => _toServer -= value; }
            event DatagramHandler IClientTransport.OnDataReceived { add => _toClient += value; remove => _toClient -= value; }

            void IServerTransport.Send(EndPoint endpoint, ReadOnlySpan<byte> datagram) => _toClient?.Invoke(null, datagram);
            void IClientTransport.Send(ReadOnlySpan<byte> datagram) => _toServer?.Invoke(Client, datagram);
        }

        [TestMethod]
        [DataRow(DtlsVersion.Dtls13, (ushort)0x1301, false)] // TLS_AES_128_GCM_SHA256
        [DataRow(DtlsVersion.Dtls12, (ushort)0xC02F, false)] // ECDHE_RSA_AES_128_GCM_SHA256
        [DataRow(DtlsVersion.Dtls12, (ushort)0xC02F, true)]  // of connection ids: the inner plaintext copied before it is sealed
        [DataRow(DtlsVersion.Dtls13, (ushort)0x1301, true)]
        public void NoPlaintextIsLeftInThePool(ushort version, ushort suite, bool connectionIds)
        {
            var pair = new Pair();
            var server = new DtlsServer(pair) { CipherSuites = new List<ushort> { suite }, UseConnectionIds = connectionIds, RequireCookie = false, Crypto = new NetTlsCrypto() };
            var client = new DtlsClient(pair)
            {
                MaximumVersion = version,
                CipherSuites = new List<ushort> { suite },
                UseConnectionId = connectionIds,
                ConnectionIdLength = connectionIds ? 8 : 0,
                ServerCertificateValidator = (certificate, chain) => true,
                Crypto = new NetTlsCrypto(),
            };
            int received = 0;
            server.ApplicationDataReceived += (connection, data) => connection.SendApplicationData(data);
            client.ApplicationDataReceived += (connection, data) =>
            {
                Assert.IsTrue(data.IndexOfAnyExcept(Marker) < 0, "the echo should be the marker throughout");
                received++;
            };
            bool finished = false;
            client.HandshakeFinished += (_, _) => finished = true;
            client.BeginHandshake();
            Assert.IsTrue(finished, "The handshake did not complete.");

            // of every size of the pool's that a record of these could be of
            foreach (int size in new[] { 1, 100, 1000, 1200 })
            {
                byte[] payload = new byte[size];
                payload.AsSpan().Fill(Marker);
                for (int i = 0; i < 20; i++)
                    client.SendApplicationData(payload);
            }
            Assert.AreEqual(80, received);
            client.Close();

            // Each send went out, was received and echoed, and came back before the next: its buffers are all in the pool
            // now, the last returned on top of each of its sizes. None of them is to hold a run of the plaintext.
            var rented = new List<byte[]>();
            try
            {
                foreach (int size in new[] { 16, 128, 1024, 2048 })
                {
                    for (int i = 0; i < 8; i++)
                    {
                        byte[] buffer = RecordBuffers.Pool.Rent(size);
                        rented.Add(buffer);
                        Assert.IsFalse(HasRun(buffer), $"a buffer of {buffer.Length} bytes of the pool still holds the plaintext");
                    }
                }
            }
            finally
            {
                foreach (byte[] buffer in rented)
                    RecordBuffers.Pool.Return(buffer, clearArray: true);
            }
        }

        // a run of the marker as long as a record of a byte's plaintext is not likely to be of ciphertext by chance: 1 in 2^64
        private static bool HasRun(byte[] buffer)
        {
            int run = 0;
            foreach (byte b in buffer)
            {
                run = b == Marker ? run + 1 : 0;
                if (run >= 8)
                    return true;
            }
            return false;
        }
    }
}
#endif
