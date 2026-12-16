/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.io.IOException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.core.StandardServer;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.jsse.TesterPEMFile;

/**
 * Tests that a CRL configured on a connector is applied consistently by every
 * TLS implementation, regardless of whether the server certificate is provided
 * via a key store or via PEM files.
 * <p>
 * The OpenSSL based implementation used to configure the CRL only when the
 * server certificate and key were supplied as PEM files, so with a key store
 * the CRL was silently dropped and every revoked client certificate was
 * accepted.
 * <p>
 * The certificates and CRL used here are issued by a dedicated test CA, see
 * keystore-info.txt.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final String SSL_DIR = "test/org/apache/tomcat/util/net/";
    private static final String CRL_CA_CERT_PEM = SSL_DIR + "crl-ca-cert.pem";
    private static final String CRL_PEM = SSL_DIR + "crl-ca-crl.pem";
    private static final String CLIENT_VALID_PEM = SSL_DIR + "user-crl-valid.pem";
    private static final String CLIENT_REVOKED_PEM = SSL_DIR + "user-crl-revoked.pem";

    private static final String JSSE_IMPLEMENTATION =
            "org.apache.tomcat.util.net.jsse.JSSEImplementation";
    private static final String OPENSSL_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.OpenSSLImplementation";

    private static final String KEYSTORE = "KEYSTORE";
    private static final String PEM = "PEM";

    @Parameters(name = "{0} with OpenSSL trust {2}, server certificate from {4}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (String storeType : new String[] { KEYSTORE, PEM }) {
            parameterSets.add(new Object[] {
                    "JSSE", Boolean.FALSE, Boolean.FALSE, JSSE_IMPLEMENTATION, storeType });
            parameterSets.add(new Object[] {
                    "OpenSSL", Boolean.TRUE, Boolean.TRUE, OPENSSL_IMPLEMENTATION, storeType });
            parameterSets.add(new Object[] {
                    "OpenSSL", Boolean.TRUE, Boolean.FALSE, OPENSSL_IMPLEMENTATION, storeType });
        }
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;

    @Parameter(4)
    public String serverCertificateStoreType;


    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();

        Connector connector = tomcat.getConnector();
        boolean isApr = connector.getProtocolHandlerClassName().contains("Apr");
        if (isApr) {
            /*
             * The APR/native connector always uses OpenSSL with the server
             * certificate and key provided as PEM files and the client
             * certificates verified using OpenSSL trust. The other
             * combinations are tested with the NIO and NIO2 connectors.
             */
            Assume.assumeTrue("The APR/native connector only supports OpenSSL",
                    useOpenSSL);
            Assume.assumeTrue("The APR/native connector only supports OpenSSL trust",
                    useOpenSSLTrust);
            Assume.assumeTrue("The APR/native connector only supports PEM files",
                    PEM.equals(serverCertificateStoreType));
            // See configureSSLImplementation()
            Assume.assumeTrue("tomcat-native " + Library.TCN_MAJOR_VERSION + "." +
                    Library.TCN_MINOR_VERSION + "." + Library.TCN_PATCH_VERSION +
                    " crashes when a CRL is configured (bug 63500)",
                    isOpensslAvailable() && isCrlSupportedByNative());
        }

        connector.setSecure(true);
        Assert.assertTrue(connector.setProperty("SSLEnabled", "true"));

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        sslHostConfig.setSslProtocol("tls");
        // Use TLSv1.2 so a rejected client certificate always fails the handshake
        sslHostConfig.setProtocols(Constants.SSL_PROTO_TLSv1_2);
        sslHostConfig.setCertificateVerification("required");

        // Server certificate (issued by the standard test CA)
        if (KEYSTORE.equals(serverCertificateStoreType)) {
            certificate.setCertificateKeystoreFile(new File(TesterSupport.LOCALHOST_JKS).getAbsolutePath());
        } else {
            certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_KEY_PEM).getAbsolutePath());
        }

        // Client certificate trust (the CRL test CA)
        if (useOpenSSLTrust) {
            sslHostConfig.setCaCertificateFile(new File(CRL_CA_CERT_PEM).getAbsolutePath());
        } else {
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", new TesterPEMFile(CRL_CA_CERT_PEM).getCertificates().get(0));
            sslHostConfig.setTrustStore(trustStore);
        }

        // The CRL revokes the user-crl-revoked certificate
        sslHostConfig.setCertificateRevocationListFile(new File(CRL_PEM).getAbsolutePath());

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");

        if (!isApr) {
            configureSSLImplementation(tomcat, sslImplementationName, useOpenSSL);
        }
    }


    /*
     * Control for testRevokedClientCertificateIsRejected(). A client
     * certificate that is not revoked must be accepted.
     */
    @Test
    public void testValidClientCertificateIsAccepted() throws Exception {
        configureClient(CLIENT_VALID_PEM);

        startAndCheckConnector();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * A client certificate listed in the configured CRL must be rejected. With
     * a server certificate from a key store, the OpenSSL based implementation
     * used to skip the CRL configuration entirely and accepted the revoked
     * certificate.
     */
    @Test
    public void testRevokedClientCertificateIsRejected() throws Exception {
        configureClient(CLIENT_REVOKED_PEM);

        startAndCheckConnector();

        ByteChunk res = null;
        try {
            res = getUrl("https://localhost:" + getPort() + "/");
        } catch (IOException expected) {
            // Expected. The TLS handshake failed as the client certificate has
            // been revoked.
        }
        Assert.assertNull("Revoked client certificate was accepted", res);
    }


    private void startAndCheckConnector() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.start();
        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        if (useOpenSSL) {
            // Ensure the OpenSSL context was successfully initialised
            Long openSslContext = tomcat.getConnector().findSslHostConfigs()[0].getOpenSslContext();
            Assert.assertNotNull(openSslContext);
            Assert.assertNotEquals(0, openSslContext.longValue());
        }
    }


    private static boolean isOpensslAvailable() {
        // Initialises the native library (and the Library.TCN_* versions)
        return AprLifecycleListener.isAprAvailable();
    }


    private static boolean isCrlSupportedByNative() {
        if (Library.TCN_MAJOR_VERSION != 1) {
            return Library.TCN_MAJOR_VERSION > 1;
        }
        if (Library.TCN_MINOR_VERSION != 2) {
            return Library.TCN_MINOR_VERSION > 2;
        }
        return Library.TCN_PATCH_VERSION >= 22;
    }


    private static void configureSSLImplementation(Tomcat tomcat, String sslImplementationName,
            boolean useOpenSSL) {
        if (useOpenSSL) {
            Assume.assumeTrue("OpenSSL (tomcat-native) is not available",
                    isOpensslAvailable());
            // tomcat-native 1.2.17 to 1.2.21 crash the JVM whenever a CRL is
            // configured for OpenSSL (bug 63500, fixed in 1.2.22) regardless
            // of how the server certificate is provided.
            Assume.assumeTrue("tomcat-native " + Library.TCN_MAJOR_VERSION + "." +
                    Library.TCN_MINOR_VERSION + "." + Library.TCN_PATCH_VERSION +
                    " crashes when a CRL is configured (bug 63500)",
                    isCrlSupportedByNative());
            StandardServer server = (StandardServer) tomcat.getServer();
            AprLifecycleListener listener = new AprLifecycleListener();
            listener.setSSLRandomSeed("/dev/urandom");
            server.addLifecycleListener(listener);
        }
        tomcat.getConnector().setAttribute("sslImplementationName", sslImplementationName);
    }


    private static void configureClient(String clientPem) throws Exception {
        TesterPEMFile pemFile = new TesterPEMFile(clientPem);
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);
        keyStore.setKeyEntry("client", pemFile.getPrivateKey(), TesterSupport.JKS_PASS.toCharArray(),
                pemFile.getCertificates().toArray(new Certificate[0]));
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, TesterSupport.JKS_PASS.toCharArray());

        SSLContext sc = SSLContext.getInstance(Constants.SSL_PROTO_TLSv1_2);
        sc.init(kmf.getKeyManagers(), TesterSupport.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
    }
}
