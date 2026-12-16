/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testInputNeedRead01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed02() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 4
        testInput.put((byte) 0);
        testInput.put((byte) 4);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello size 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test
    public void testSniValueIsLowerCase() throws IOException {
        // SSLHostConfig look-ups and the strictSni check are case insensitive
        // so the SNI value must be presented in lower case
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(createClientHello("LocalHost"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        Assert.assertEquals("localhost", extractor.getSNIValue());
    }


    @Test(expected=IOException.class)
    public void testSniValueTrailingPeriod() throws IOException {
        // RFC 6066 does not allow a trailing period in the SNI host name
        new TLSClientHelloExtractor(createClientHello("localhost."));
    }


    private static ByteBuffer createClientHello(String sniHostName) {
        byte[] name = sniHostName.getBytes(StandardCharsets.UTF_8);
        // Server name list length (2), name type (1), name length (2), name
        int sniDataLength = 2 + 1 + 2 + name.length;
        // Extension type (2), extension data length (2), extension data
        int extensionsLength = 2 + 2 + sniDataLength;
        // Version (2), random (32), session ID length (1), cipher suites
        // length (2) and one cipher suite (2), compression methods length (1)
        // and one compression method (1), extensions length (2), extensions
        int clientHelloLength = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensionsLength;
        // Handshake type (1), handshake length (3), client hello
        int recordLength = 1 + 3 + clientHelloLength;

        ByteBuffer bb = ByteBuffer.allocate(1024);
        // TLS handshake record, TLS 1.0
        bb.put((byte) 22);
        bb.put((byte) 3);
        bb.put((byte) 1);
        bb.putShort((short) recordLength);
        // Client hello
        bb.put((byte) 1);
        bb.put((byte) 0);
        bb.putShort((short) clientHelloLength);
        // TLS 1.2
        bb.put((byte) 3);
        bb.put((byte) 3);
        // Random
        bb.put(new byte[32]);
        // No session ID
        bb.put((byte) 0);
        // One cipher suite (TLS_RSA_WITH_AES_128_CBC_SHA)
        bb.putShort((short) 2);
        bb.putShort((short) 0x002f);
        // Null compression only
        bb.put((byte) 1);
        bb.put((byte) 0);
        // Extensions
        bb.putShort((short) extensionsLength);
        // Server name extension
        bb.putShort((short) 0);
        bb.putShort((short) sniDataLength);
        bb.putShort((short) (1 + 2 + name.length));
        bb.put((byte) 0);
        bb.putShort((short) name.length);
        bb.put(name);
        return bb;
    }


    public void doTestInputMalformed(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        extractor.getResult();
    }


    public void doTestInputNeedRead(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        ExtractorResult result = extractor.getResult();
        Assert.assertEquals(ExtractorResult.NEED_READ, result);
    }
}
