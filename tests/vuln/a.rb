class UsersController < ApplicationController
  def show
    id = params[:id]
    User.where("name = '#{id}'") # EXPECT CWE-89
    system("ping #{params[:host]}") # EXPECT CWE-78
    out = `ls #{id}` # EXPECT CWE-78
    eval(params[:code]) # EXPECT CWE-95
    Marshal.load(cookies[:s]) # EXPECT CWE-502
    File.read("/data/" + id) # EXPECT CWE-22
    redirect_to params[:url] # EXPECT CWE-601
    Digest::MD5.hexdigest(id) # EXPECT CWE-328
  end
end
