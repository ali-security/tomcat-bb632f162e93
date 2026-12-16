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
package org.apache.tomcat.util.net.jsse;

import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.util.List;

/**
 * Test helper that exposes the package private {@link PEMFile} to tests in
 * other packages.
 */
public class TesterPEMFile {

    private final PEMFile pemFile;

    public TesterPEMFile(String filename) throws Exception {
        pemFile = new PEMFile(filename);
    }

    public List<X509Certificate> getCertificates() {
        return pemFile.getCertificates();
    }

    public PrivateKey getPrivateKey() {
        return pemFile.getPrivateKey();
    }
}
