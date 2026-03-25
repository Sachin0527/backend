<<<<<<< HEAD
class ApiResponse {
  constructor(statusCode, message, data) {
    this.statusCode = statusCode < 400;
    this.message = message;
    this.data = data;
  }
}   

export { ApiResponse };
=======
class ApiResponse{
    constructor(statusCode,
        data, 
        messages ="Success"){
        this.statusCode=statusCode
        this.data=data
        this.messages=messages
        this.success=statusCode<400

    }
}

export {ApiResponse}
>>>>>>> 7dd1520bba9d14f1fae883d9709889040ced953c
