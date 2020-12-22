using Newtonsoft.Json;
using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace CertConsoleApp
{
    class Program
    {
        static void Main(string[] args)
        {
            var jwkStr = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"916bc9b2-3b83-47b2-982f-67eb4275591e\",\"n\":\"0L9nLVYGAXj07zgiBD6UADq5XsEy_1ZLTElq43j5SeeZ3zKVRXCbSpC6EFhzuORC9cV1NMLqs4f-Nm8pfF1abCcBUuOQ3J16AM8cmbeDw1flBvzjH_hLH7tqVBxziKtjT1mYvn9JOid-8fipguxVitFwZJaOIqc2Y6d92MLkfesA5PuxKi-JSgtn7xUEoBqSpx8CU8QB8E2vf6ULZK3rqUH5Z66U98VpdhvU5Z2h0O_FsZLInI86g8sigauiIsorVI5A0mjItlFYXemoCWa_SzvHQ9FKEkVzJISTUL6Sbq_ykCygywtgbpoN1v7tPiB8YURIq0DpV1AEiBSooE1v4epcUiwnABasi0Zx_-CU90oFpNj13HBo_C4KhhxvugXtPwj_zHyG3ZI1yduuOj1qRvUu92_8udMKptS5nge15050Xt26VQPqvOgoVjn2RxMEhVe5dSw9SRzs_rXs1dBTMl5j_9uXL2dVV3M4nlkWa-ZScAk5TZUs7zW5HdgsOQrj\"}";
            var authCode = new AuthenticationCode
            {
                userAuthComponents = new UserAuthComponent
                {
                    accessToken = "oUr3O+cIIH6dYxqEz6Gu4EltguRC4RBVWMjXjoAdYj0=",
                    challengeCode = "1111"
                }
            };
            var authCodeJson = JsonConvert.SerializeObject(authCode);


            var rsa = new Chilkat.Rsa();
            var pubKey = new Chilkat.PublicKey();
            var success = pubKey.LoadFromString(jwkStr);

            if (success != true)
            {
                Console.WriteLine(pubKey.LastErrorText);
            }

            success = rsa.ImportPublicKeyObj(pubKey);
            if (success != true)
            {
                Console.WriteLine(rsa.LastErrorText);
            }

            bool usePrivateKey = false;
            var encryptedBytes = rsa.EncryptString(authCodeJson, usePrivateKey);
            if (rsa.LastMethodSuccess != true)
            {
                Console.WriteLine(rsa.LastErrorText);
            }

            var pubKeyString = pubKey.GetPem(false);

            var cypherText = Convert.ToBase64String(encryptedBytes);

            Console.WriteLine("KEY: *************************************\n");
            Console.WriteLine(pubKey.GetPem(false));
            Console.WriteLine("\nChilkat: *************************************\n");
            Console.WriteLine(cypherText);
            Console.WriteLine("\nBouncy Castle: *************************************\n");

            var result = BouncyCastleHelper.GenerateKey(pubKeyString, authCodeJson);
            Console.WriteLine(result);

            Console.WriteLine("\nJWT: *************************************\n");

            //SUCCESSSSSSSSS
            var result2 = BouncyCastleHelper.GenerateKey2(pubKey.GetPem(false), authCode);
            Console.WriteLine(result2);
        }
    }

    public class AuthenticationCode
    {
        public UserAuthComponent userAuthComponents { get; set; }
    }

    public class UserAuthComponent
    {
        public string accessToken { get; set; }
        public string challengeCode { get; set; }
    }
}


//////


using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Jose;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using Org.BouncyCastle.Security;

namespace CertConsoleApp
{
    public class BouncyCastleHelper
    {
        public static string GenerateKey(string publicKey, string data)
        {
            PemReader pemReader = new PemReader(new StringReader(publicKey));
            AsymmetricKeyParameter asymmetricKeyParameter = (AsymmetricKeyParameter)pemReader.ReadObject();
            RSAParameters rsaParameters = DotNetUtilities.ToRSAParameters((RsaKeyParameters)asymmetricKeyParameter);

            RSACryptoServiceProvider rsa = new RSACryptoServiceProvider();
            rsa.ImportParameters(rsaParameters);

            var dataBytes = Encoding.UTF8.GetBytes(data);

            byte[] ciphertext = rsa.Encrypt(dataBytes, RSAEncryptionPadding.OaepSHA1);
            string cipherresult = Convert.ToBase64String(ciphertext);

            return cipherresult;
        }

        public static string GenerateKey2(string publicKey, AuthenticationCode data)
        {
            PemReader pemReader = new PemReader(new StringReader(publicKey));
            AsymmetricKeyParameter asymmetricKeyParameter = (AsymmetricKeyParameter)pemReader.ReadObject();
            RSAParameters rsaParameters = DotNetUtilities.ToRSAParameters((RsaKeyParameters)asymmetricKeyParameter);

            RSACryptoServiceProvider rsa = new RSACryptoServiceProvider();
            rsa.ImportParameters(rsaParameters);

            var result = JWT.Encode(data, rsa, JweAlgorithm.RSA_OAEP, JweEncryption.A256GCM);

            return result;
        }
    }
}
