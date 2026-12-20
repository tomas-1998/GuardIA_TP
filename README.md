Commands for creating certificates and keys

	Generating certificate authority

		# Create CA private key (2048-bit RSA)
		openssl genrsa -out ca.key 2048

		# Create a self-signed root certificate (valid for 10 years)
		openssl req -x509 -new -nodes -key ca.key -sha256 -days 3650 -out ca.crt \
    -subj "/C=US/ST=CA/L=City/O=MyOrg/CN=MyRootCA"
    
    	Generating server certificate
    
    		# Server private key
		openssl genrsa -out server.key 2048

		# Create CSR (Certificate Signing Request)
		openssl req -new -key server.key -out server.csr \
    -subj "/C=US/ST=CA/L=City/O=MyOrg/CN=localhost"

		# Sign the CSR with the CA
		openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out server.crt -days 365 -sha256
    
    	Generating client certificate
    
    		# Client private key
		openssl genrsa -out client.key 2048

		# Create CSR
		openssl req -new -key client.key -out client.csr \
    -subj "/C=US/ST=CA/L=City/O=MyOrg/CN=client"

		# Sign the CSR with the CA
		openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
    -out client.crt -days 365 -sha256
    
Commands for compiling client and server


	gcc -Wall -o TEE_Agent TEE_Agent.c -L/usr/lib -lssl -lcrypto -ltspi -lpthread
	
	gcc -Wall -o Target_Agent Target_Agent.c -L/usr/lib -lssl -lcrypto


Executing Target Agent

	sudo ./Target_Agent certs/server.crt certs/server.key certs/ca.crt client_hash permissions_file.txt
	
Executing TEE Agent

	Without TPM: sudo TRUSTED_ENV=1 ./TEE_Agent certs/client.crt certs/client.key certs/ca.crt Target_Agent_ip PTtoolfile PTtoolfileHash number_of_runs
	
	Without TRUSTED_ENV=1 TEE Agent wont execute due to the fact that this is confirming that the code is running in a TEE. Otherwise, code is not running in a TEE
	
	When TPM is active: sudo ./TEE_Agent certs/client.crt certs/client.key certs/ca.crt Target_Agent_ip PTtoolfile PTtoolfileHash number_of_runs
	
	Example: sudo ./TEE_Agent certs/client.crt certs/client.key certs/ca.crt 192.168.2.4 tool.enc cd7424130a8eee6b072607aae93febbf570fc41f77fef29af38ea41ff6be2495 2
	

Generate hash of a file

	openssl dgst -sha256 filename

Generate server public key

	openssl x509 -in server.crt -pubkey -noout > server_pubkey.pem
	
Generate client public key

	openssl x509 -in client.crt -pubkey -noout > client_pubkey.pem
	
Generate client aes key and aes iv

	openssl rand -hex 32 > certs/aes_client.key

	openssl rand -hex 16 > certs/aes_client.iv
	
	
Generate server aes key and aes iv

	openssl rand -hex 32 > certs/aes_server.key
	
	openssl rand -hex 16 > certs/aes_server.iv
	
	
Encrypt PT tool file with aes key

	openssl enc -aes-256-cbc -in tool.sh -out tool.enc -K $(cat certs/aes_client.key) -iv $(cat certs/aes_client.iv)
	
	
Client signs tool.enc

	openssl dgst -sha256 -sign certs/client.key -out tool.sig tool.enc
	
Example of the format of permissions file:

	ALLOW 192.168.2.5 8:00-18:00
	
	Time inteval is optional
