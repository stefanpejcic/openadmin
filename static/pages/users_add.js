$(document).ready(function() {
    const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
    
    if (!csrfToken) {
        console.error("CSRF token is missing!");
        return;  // Exit if no CSRF token found
    }

    // IMPORT CP ACCOUNTS
    $('#userimportForm').on('submit', function(event) {
        event.preventDefault(); // Prevent the default form submission

        const backupType = $('input[name="backup_type"]:checked').val(); 

        const formData = $(this).serialize();
 
        $.ajax({
            type: 'POST',
            url: '/import/' + backupType, // cpanel or cyberpanel
            headers: {
                'X-CSRFToken': csrfToken
            },
            data: formData,
            success: function(response) {
                if (response.status === 'success') {
                    window.location.href = '/import/' + backupType;
                } else {
                    showToast(response.message, 'error');
                }
            },
            error: function(xhr, status, error) {
                showToast('An error occurred: ' + error, 'error');
            }
        });
    });
});

// Generate Random Username and Password
function generateRandomUsername(length) {
    const charset = "abcdefghijklmnopqrstuvwxyz0123456789";
    let result = "";
    for (let i = 0; i < length; i++) {
        const randomIndex = Math.floor(Math.random() * charset.length);
        result += charset.charAt(randomIndex);
    }
    return result;
}

function generateRandomStrongPassword(length) {
    const charset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+";
    let result = "";
    for (let i = 0; i < length; i++) {
        const randomIndex = Math.floor(Math.random() * charset.length);
        result += charset.charAt(randomIndex);
    }
    return result;
}

// Form for New User
window.onload = function() {
    const generatedPassword = generateRandomStrongPassword(16);
    document.getElementById("admin_password").value = generatedPassword;
};

document.getElementById("generatePassword").addEventListener("click", function() {
    const generatedPassword = generateRandomStrongPassword(16);
    document.getElementById("admin_password").value = generatedPassword;
    const passwordField = document.getElementById("admin_password");
    if (passwordField.type === "password") {
        passwordField.type = "text";
    }
});

document.getElementById("togglePassword").addEventListener("click", function() {
    const passwordField = document.getElementById("admin_password");
    if (passwordField.type === "password") {
        passwordField.type = "text";
    } else {
        passwordField.type = "password";
    }
});

// Create a New User
document.getElementById("CreateUserButton").addEventListener("click", function() {
    var form = document.getElementById("userForm");

    // Validate the form
    if (form.checkValidity() === false) {
        form.reportValidity(); // This will show the validation errors
        return; // Stop the execution if the form is not valid
    }

    // Native checkValidity() won't catch this: the plan radio input isn't
    // rendered at all when there are no plans, so the field is simply absent.
    if (!form.querySelector('input[name="plan_name"]:checked')) {
        showToast("Select a plan before creating the user. If none are listed, create a plan first.", 'error');
        return;
    }

    var createUserButton = document.getElementById("CreateUserButton");
    createUserButton.disabled = true;
    createUserButton.innerHTML = '<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" class="remixicon size-4 shrink-0 animate-spin"><circle cx="12" cy="12" r="9" stroke="currentColor" stroke-opacity=".25" stroke-width="3"/><path d="M21 12a9 9 0 0 0-9-9" stroke="currentColor" stroke-width="3" stroke-linecap="round"/></svg> Creating user…';

    submitForm(form, false); // Initial form submission without debugging

    const username = document.getElementById('admin_username').value;
    const password = document.getElementById('admin_password').value;


// Create alert element
const actions = document.getElementById('user-actions');
actions.replaceChildren();


// Create new login button/link
const newLink = document.createElement('div');
newLink.classList.add('flex', 'items-center');

newLink.classList.add('gap-2');
newLink.innerHTML = `
  <a href="/login/token/${encodeURIComponent(username)}" target="_blank" class="relative inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md border text-center font-medium transition-all duration-100 ease-in-out outline outline-0 outline-offset-2 outline-blue-500 focus-visible:outline-2 px-3 py-2 text-sm border-black bg-black text-white hover:bg-gray-800 dark:border-gray-50 dark:bg-gray-50 dark:text-gray-900">Log in as user</a>
  <a href="/user/new" class="relative inline-flex items-center justify-center gap-1.5 whitespace-nowrap rounded-md border text-center font-medium transition-all duration-100 ease-in-out outline outline-0 outline-offset-2 outline-blue-500 focus-visible:outline-2 px-3 py-2 text-sm border-gray-300 bg-white text-gray-900 shadow-xs hover:bg-gray-50 dark:border-gray-800 dark:bg-gray-950 dark:text-gray-50 dark:hover:bg-gray-900/60">Create another</a>
`;


    function submitForm(form, debug) {
        const csrfToken = document.querySelector('meta[name="csrf-token"]').getAttribute('content');
        var formData = new FormData(form);
        var statusMessageDiv = document.getElementById("statusMessage");
        statusMessageDiv.innerText = ""; // Clear previous messages

        const scrollinglogAreaDiv = document.getElementById("scrollinglogAreaDiv");
        scrollinglogAreaDiv.classList.remove("hidden");
        scrollinglogAreaDiv.classList.add("active"); // for spinner
        scrollinglogAreaDiv.classList.add("block"); // display

        const createUserForm = document.getElementById("userForm");
        createUserForm.classList.add("hidden"); // Hide form on submit

    const username = document.getElementById('admin_username').value;
    const password = document.getElementById('admin_password').value;



document.getElementById('title').textContent = `Creating user…`;
document.getElementById('subtitle').textContent = `Creating user: '${username}', please wait for the process to finish.`;



        fetch("/user/new", {
            method: "POST",
            headers: {
                'X-CSRFToken': csrfToken
            },
            body: formData
        }).then(response => {
            if (!response.ok) {
                throw new Error("Network response was not ok");
            }
            return response.body.getReader(); // Get the reader from the response body
        }).then(reader => {
            const decoder = new TextDecoder();
            const stream = new ReadableStream({
                start(controller) {
                    function read() {
                        reader.read().then(({ done, value }) => {
                            if (done) {
                                controller.close();
                                return;
                            }
                            const text = decoder.decode(value);
                            statusMessageDiv.innerText += text; // Append new message
                            scrollinglogAreaDiv.scrollTop = scrollinglogAreaDiv.scrollHeight; // Auto-scroll
                            
                            // Check if the message contains specific info to trigger toast notifications
                            if (text.includes("Successfully added user")) {
                                showToast(`Success, user ${username} was created successfully.`, 'success');

document.getElementById('title').textContent = `User created successfully`;
document.getElementById('subtitle').textContent = `Username: ${username} · Password: ${password}`;
actions.replaceChildren(newLink);
createUserForm.classList.add("hidden");

                            } else if (text.toLowerCase().includes("error")) {
                                showToast("Error, please check the log below the form.", 'error');
                                createUserForm.classList.remove("hidden");

document.getElementById('title').textContent = `Couldn't create user`;
document.getElementById('subtitle').textContent = `Error creating user: '${username}', please check the log below the form.`;

                            }
                            read(); // Continue reading
                        });
                    }
                    read();
                }
            });

            return new Response(stream).text();
        }).then(text => {
            createUserButton.disabled = false;
            createUserButton.innerHTML = 'Create user';

            const response = JSON.parse(text);

            document.getElementById("scrollinglogAreaDiv").classList.remove("active");
            createUserForm.classList.remove("hidden");

            // Check for messages from server to display in the status message
            if (response.message && response.message.includes("consider purchasing the Enterprise version")) {
                const updatedMessage = response.message.replace(
                    "consider purchasing the Enterprise version",
                    '<a href="https://my.openpanel.com/index.php?rp=/store/openpanel/enterprise-license&billingcycle=annually&skipconfig=1" target="_blank" rel="noopener" class="inline-flex items-center gap-1 text-blue-500 hover:underline hover:underline-offset-4">consider purchasing the Enterprise version<svg aria-hidden="true" xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="currentColor" class="remixicon size-3.5 shrink-0"><path d="M16.0037 9.41421L7.39712 18.0208L5.98291 16.6066L14.5895 8H7.00373V6H18.0037V17H16.0037V9.41421Z"/></svg></a>'
                );
                statusMessageDiv.innerHTML = updatedMessage;
                createUserForm.classList.remove("hidden");
            } else if (response.message && !response.message.includes("Successfully added user")) {
                const toastMessage = `Error, please check the log below the form.`;
                showToast(toastMessage, 'error');
document.getElementById('title').textContent = `Couldn't create user`;
document.getElementById('subtitle').textContent = `Error creating user: '${username}', please check the log below the form.`;


                createUserForm.classList.remove("hidden");
            } else if (response.message && response.message.includes("Successfully added user")) {
                showToast(`Success, user ${username} was created successfully.`, 'success');

document.getElementById('title').textContent = `User created successfully`;
document.getElementById('subtitle').textContent = `Username: ${username} · Password: ${password}`;
actions.replaceChildren(newLink);
createUserForm.classList.add("hidden");



            }
        }).catch(error => {
            createUserButton.disabled = false;
            createUserButton.innerHTML = 'Create user';
            document.getElementById("scrollinglogAreaDiv").classList.remove("active");
            //const toastMessage = `Error occurred, please try again later.`;
            //showToast(toastMessage, 'error');
        });
    }
});

